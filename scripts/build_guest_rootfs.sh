#!/usr/bin/env bash
set -euo pipefail

# Build shared QEMU guest rootfs (guest/rootfs.ext4) + virtualfp-bench.tar + guest binaries.
# Run on host (uses Docker to assemble rootfs without requiring host sudo).

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GUEST_DIR="$ROOT_DIR/guest"
mkdir -p "$GUEST_DIR"

echo "=== 1. Compiling syscall_bench, syscall_trace.bpf.o, trace_loader in Ubuntu 24.04 container ==="
docker run --rm \
    -v "$ROOT_DIR:/work" \
    -w /work/src \
    ubuntu:24.04 bash -c '
        set -euo pipefail
        export DEBIAN_FRONTEND=noninteractive
        apt-get update -qq
        apt-get install -y -qq --no-install-recommends clang llvm gcc libc6-dev libbpf-dev libelf-dev zlib1g-dev linux-libc-dev make file
        make clean
        make CC=gcc BPF_CLANG=clang core_bench
        file core_bench/syscall_bench core_bench/syscall_trace.bpf.o core_bench/trace_loader
    '

echo "=== 2. Building virtualfp-bench:latest Docker image and exporting tar ==="
docker build -f "$ROOT_DIR/Dockerfile.bench" -t virtualfp-bench:latest "$ROOT_DIR"
docker save virtualfp-bench:latest -o "$GUEST_DIR/virtualfp-bench.tar"
chmod 644 "$GUEST_DIR/virtualfp-bench.tar"
ls -lh "$GUEST_DIR/virtualfp-bench.tar"

echo "=== 3. Building virtualfp-guest-rootfs image ==="
docker build -f "$ROOT_DIR/Dockerfile.guest" -t virtualfp-guest-rootfs:latest "$ROOT_DIR"

echo "=== 4. Exporting rootfs and creating guest/rootfs.ext4 ==="
CID=$(docker create virtualfp-guest-rootfs:latest /bin/true)
trap 'docker rm -f "$CID" >/dev/null 2>&1 || true' EXIT

docker export "$CID" -o "$GUEST_DIR/rootfs.tar"

docker run --rm \
    -v "$ROOT_DIR:/work" \
    ubuntu:24.04 bash -c '
        set -euo pipefail
        export DEBIAN_FRONTEND=noninteractive
        apt-get update -qq
        apt-get install -y -qq --no-install-recommends e2fsprogs tar

        STAGE=/tmp/guest-root
        rm -rf "$STAGE"
        mkdir -p "$STAGE"
        tar -xf /work/guest/rootfs.tar -C "$STAGE"

        mkdir -p "$STAGE/work" "$STAGE/opt/virtualfp" "$STAGE/sys/fs/cgroup" "$STAGE/sys/fs/bpf" "$STAGE/var/lib/docker" "$STAGE/run"
        cp /work/src/core_bench/syscall_bench /work/src/core_bench/syscall_trace.bpf.o /work/src/core_bench/trace_loader "$STAGE/opt/virtualfp/"

        cat > "$STAGE/sbin/virtualfp-init" << '\''INIT_EOF'\''
#!/bin/bash
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
mkdir -p /dev/pts /dev/shm /run /tmp /sys/fs/cgroup /sys/fs/bpf /sys/kernel/debug /work
mount -t devpts devpts /dev/pts
mount -t tmpfs tmpfs /dev/shm
mount -t tmpfs tmpfs /run
mount -t tmpfs tmpfs /tmp
mount -t cgroup2 none /sys/fs/cgroup
mount -t debugfs debugfs /sys/kernel/debug
mount -t bpf bpffs /sys/fs/bpf

hostname virtualfp-guest
ip link set lo up || true

mount -t 9p -o trans=virtio,version=9p2000.L,msize=104857600 work /work || {
    echo "ERROR: failed to mount 9p /work"
    exec /bin/bash
}

# Parse command after "--" from /proc/cmdline or script env
GUEST_CMD=""
if grep -q "virtualfp_cmd=" /proc/cmdline; then
    GUEST_CMD=$(sed -n "s/.*virtualfp_cmd=\([^ ]*\).*/\1/p" /proc/cmdline)
fi

if [ -n "$GUEST_CMD" ] && [ -x "$GUEST_CMD" ]; then
    echo "=== Running guest script: $GUEST_CMD ==="
    "$GUEST_CMD"
    RC=$?
    echo "=== Guest script exited with code $RC ==="
else
    echo "=== Starting interactive guest shell ==="
    /bin/bash
fi

sync
poweroff -f || echo o > /proc/sysrq-trigger
sleep 10
INIT_EOF
        chmod +x "$STAGE/sbin/virtualfp-init"

        rm -f /work/guest/rootfs.ext4
        truncate -s 2500M /work/guest/rootfs.ext4
        mkfs.ext4 -F -d "$STAGE" /work/guest/rootfs.ext4
        rm -rf "$STAGE" /work/guest/rootfs.tar
        ls -lh /work/guest/rootfs.ext4
    '
