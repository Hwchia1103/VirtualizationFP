#!/usr/bin/env bash
set -euo pipefail

# Launch QEMU guest with identical hardware settings for baseline or uno kernel.
# Run inside uno-kprobe:latest container (or host with qemu-system-x86_64).

WORK_DIR="${WORK_DIR:-/work}"
KERNEL_MODE="${1:?Usage: $0 <baseline|uno> [guest_script_path] [extra_cmdline]}"
GUEST_SCRIPT="${2:-}"
EXTRA_CMDLINE="${3:-}"

BZIMAGE="$WORK_DIR/build/$KERNEL_MODE/arch/x86/boot/bzImage"
ROOTFS="$WORK_DIR/guest/rootfs.ext4"

if [ ! -f "$BZIMAGE" ]; then
    echo "ERROR: bzImage not found: $BZIMAGE" >&2
    exit 1
fi
if [ ! -f "$ROOTFS" ]; then
    echo "ERROR: guest rootfs not found: $ROOTFS" >&2
    exit 1
fi

SMP="${QEMU_SMP:-2}"
MEM="${QEMU_MEM:-2048}"
GDB_PORT="${QEMU_GDB_PORT:-1234}"

ACCEL_ARGS=()
if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then
    ACCEL_ARGS=(-machine accel=kvm -cpu host)
    echo "[run_guest] Using accelerator: KVM (-cpu host, smp=$SMP, mem=${MEM}M)"
else
    ACCEL_ARGS=(-machine accel=tcg -cpu max)
    echo "[run_guest] WARNING: /dev/kvm unavailable; falling back to TCG (functional verification only)"
fi

CMDLINE="root=/dev/vda rw rootwait console=ttyS0,115200 nokaslr init=/sbin/virtualfp-init"
if [ -n "$GUEST_SCRIPT" ]; then
    CMDLINE+=" virtualfp_cmd=$GUEST_SCRIPT"
fi
if [ -n "$EXTRA_CMDLINE" ]; then
    CMDLINE+=" $EXTRA_CMDLINE"
fi

GDB_ARGS=()
if [ "${ENABLE_GDB:-0}" = "1" ]; then
    GDB_ARGS=(-gdb "tcp::${GDB_PORT}")
    echo "[run_guest] GDB stub enabled on tcp::${GDB_PORT}"
fi

exec qemu-system-x86_64 \
    -nodefaults \
    -no-reboot \
    "${ACCEL_ARGS[@]}" \
    -smp "$SMP" \
    -m "$MEM" \
    -device virtio-rng-pci \
    -drive "file=$ROOTFS,format=raw,if=virtio,snapshot=on" \
    -fsdev "local,id=work,path=$WORK_DIR,security_model=none" \
    -device "virtio-9p-pci,fsdev=work,mount_tag=work" \
    -netdev user,id=net0 \
    -device virtio-net-pci,netdev=net0 \
    -display none \
    -serial stdio \
    "${GDB_ARGS[@]}" \
    -kernel "$BZIMAGE" \
    -append "$CMDLINE"
