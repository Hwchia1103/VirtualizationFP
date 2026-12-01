#!/usr/bin/env bash
set -euo pipefail

# Stage 1: Reproduce author's microbenchmark on both baseline and uno kernels.
# Run inside uno-kprobe:latest container (with --device=/dev/kvm if available).

WORK_DIR="${WORK_DIR:-/work}"
RES_DIR="$WORK_DIR/results"
mkdir -p "$RES_DIR"

run_one_microbench() {
    local mode="$1"
    local build_dir="$WORK_DIR/build/$mode"
    local log_file="$RES_DIR/microbench_${mode}.log"
    local bzimage="$build_dir/arch/x86/boot/bzImage"
    local ko="$build_dir/samples/kprobes/kprobe_example.ko"
    local test_bin="$WORK_DIR/build/test"

    if [ ! -f "$bzimage" ] || [ ! -f "$ko" ] || [ ! -f "$test_bin" ]; then
        echo "ERROR: missing build artifact for $mode" >&2
        exit 1
    fi

    local accel="tcg"
    local cpu_flag="-cpu max"
    if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then
        accel="kvm"
        cpu_flag="-cpu host"
    fi

    echo "=== Running author microbenchmark for $mode (accel=$accel) ==="

    # Create non-interactive guest script
    local guest_sh="$WORK_DIR/build/microbench_cmd_${mode}.sh"
    cat > "$guest_sh" <<EOF
#!/bin/bash
set -e
echo "=== GUEST UNAME ==="
uname -a
echo "=== ACCEL=${accel} ==="
echo "=== LOADING kprobe_example.ko ==="
insmod ${ko}
sleep 1
echo "=== KPROBES LIST ==="
cat /sys/kernel/debug/kprobes/list || true
echo "=== RUNNING AUTHOR MICROBENCHMARK (3 runs) ==="
for i in 1 2 3; do
    echo -n "Run \$i: "
    ${test_bin}
done
rmmod kprobe_example || true
EOF
    chmod +x "$guest_sh"

    # Boot with author's q script from the kernel build directory
    (
        cd "$build_dir"
        if [ "$accel" = "kvm" ]; then
            QEMUARG="" /atc24/q -N 2 -M 2048 "$bzimage" "$guest_sh"
        else
            # Fallback if KVM unavailable: invoke QEMU directly with TCG
            /work/scripts/run_guest.sh "$mode" "$guest_sh"
        fi
    ) 2>&1 | tee "$log_file"
}

run_one_microbench baseline
run_one_microbench uno
