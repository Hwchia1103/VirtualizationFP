#!/usr/bin/env bash
set -euo pipefail

# Run inside the outer uno-kprobe:latest container with /home/chia/VirtualFP mounted at /work.
# Builds both baseline and uno kernels into separate out-of-tree directories under /work/build/.

WORK_DIR="${WORK_DIR:-/work}"
LINUX_SRC="${LINUX_SRC:-/atc24/linux}"
BASE_CONFIG="${BASE_CONFIG:-/atc24/linux/.config}"
UNO_LLVM_BIN="${UNO_LLVM_BIN:-/atc24/llvm-project/build/bin}"
JOBS="${JOBS:-$(nproc)}"

mkdir -p "$WORK_DIR/build/baseline" "$WORK_DIR/build/uno" "$WORK_DIR/results"

# Kbuild refuses out-of-tree builds (O=...) if the source tree contains .config
SAVED_BASE_CONFIG="/tmp/atc24_base.config"
if [ -f "$BASE_CONFIG" ]; then
    cp "$BASE_CONFIG" "$SAVED_BASE_CONFIG"
fi
if [ -f "$LINUX_SRC/.config" ]; then
    rm -f "$LINUX_SRC/.config"
fi
BASE_CONFIG="$SAVED_BASE_CONFIG"

apply_common_config() {
    local out_dir="$1"
    local mode="$2" # baseline or uno

    cp "$BASE_CONFIG" "$out_dir/.config"

    # Common options needed for eBPF tracing + Docker-in-QEMU + live verification
    "$LINUX_SRC/scripts/config" --file "$out_dir/.config" \
        -d WERROR \
        -e BPF \
        -e BPF_SYSCALL \
        -e BPF_JIT \
        -e BPF_EVENTS \
        -e CGROUP_BPF \
        -e KPROBES \
        -e OPTPROBES \
        -e KPROBE_EVENTS \
        -e KPROBE_EVENTS_ON_NOTRACE \
        -e DEBUG_INFO_BTF \
        -e OVERLAY_FS \
        -e EXT4_FS \
        -e BRIDGE \
        -e BRIDGE_NETFILTER \
        -e VETH \
        -e NETFILTER \
        -e IP_NF_IPTABLES \
        -e IP_NF_FILTER \
        -e IP_NF_NAT \
        -e IP_NF_TARGET_MASQUERADE \
        -e NETFILTER_XT_MATCH_ADDRTYPE \
        -e NETFILTER_XT_MATCH_CONNTRACK \
        -e NETFILTER_XT_NAT \
        -e NETFILTER_XT_TARGET_MASQUERADE \
        -e PROC_KCORE

    if [ "$mode" = "uno" ]; then
        "$LINUX_SRC/scripts/config" --file "$out_dir/.config" \
            -e CFI_CLANG \
            -e KPROBES_NOP_OPT
    else
        "$LINUX_SRC/scripts/config" --file "$out_dir/.config" \
            -e CFI_CLANG \
            -d KPROBES_NOP_OPT
    fi
}

build_one() {
    local mode="$1"
    local out_dir="$WORK_DIR/build/$mode"
    local env_path="$PATH"
    local llvm_arg="1"
    local clang_bin="clang"
    local lld_bin="ld.lld"
    local objdump_bin="llvm-objdump"

    mkdir -p "$out_dir"

    if [ "$mode" = "uno" ]; then
        if [ ! -x "$UNO_LLVM_BIN/clang" ]; then
            echo "ERROR: Uno LLVM clang not found at $UNO_LLVM_BIN/clang" >&2
            exit 1
        fi
        env_path="$UNO_LLVM_BIN:$PATH"
    elif [ "$mode" = "baseline-clang16" ]; then
        if ! command -v clang-16 >/dev/null 2>&1 || ! command -v ld.lld-16 >/dev/null 2>&1; then
            echo "=== Installing unmodified Ubuntu clang-16 / lld-16 / llvm-16 ==="
            apt-get update -qq
            apt-get install -y -qq --no-install-recommends clang-16 lld-16 llvm-16
        fi
        llvm_arg="-16"
        clang_bin="clang-16"
        lld_bin="ld.lld-16"
        objdump_bin="llvm-objdump-16"
    fi

    echo "=== Configuring $mode kernel in $out_dir ==="
    apply_common_config "$out_dir" "$mode"

    PATH="$env_path" make -C "$LINUX_SRC" O="$out_dir" LLVM="$llvm_arg" olddefconfig

    {
        echo "mode=$mode"
        echo "date=$(date -Iseconds)"
        echo "linux_commit=$(git -C "$LINUX_SRC" rev-parse HEAD 2>/dev/null || echo unknown)"
        echo "clang_path=$(PATH="$env_path" which "$clang_bin")"
        echo "clang_version=$(PATH="$env_path" "$clang_bin" --version | head -n1)"
        echo "lld_version=$(PATH="$env_path" "$lld_bin" --version | head -n1)"
        echo "KPROBES_NOP_OPT=$(grep 'CONFIG_KPROBES_NOP_OPT' "$out_dir/.config" || true)"
        echo "OPTPROBES=$(grep 'CONFIG_OPTPROBES=' "$out_dir/.config" || true)"
        echo "CFI_CLANG=$(grep 'CONFIG_CFI_CLANG=' "$out_dir/.config" || true)"
    } > "$out_dir/toolchain_info.txt"

    echo "=== Building $mode kernel (jobs=$JOBS, LLVM=$llvm_arg) ==="
    PATH="$env_path" make -C "$LINUX_SRC" O="$out_dir" LLVM="$llvm_arg" -j"$JOBS" bzImage vmlinux modules

    # Build kprobe_example.ko sample module against this build directory
    PATH="$env_path" make -C "$LINUX_SRC" O="$out_dir" LLVM="$llvm_arg" M=samples/kprobes modules

    echo "=== Verifying built artifacts for $mode ==="
    ls -lh "$out_dir/arch/x86/boot/bzImage" "$out_dir/vmlinux" "$out_dir/samples/kprobes/kprobe_example.ko"
    echo "=== Disassembly of kprobe_bench_test_func ($mode) ==="
    PATH="$env_path" "$objdump_bin" -d --disassemble-symbols=kprobe_bench_test_func "$out_dir/vmlinux" > "$out_dir/disasm_kprobe_bench_test_func.txt" || true
    cat "$out_dir/disasm_kprobe_bench_test_func.txt"
}

TARGET="${1:-all}"
case "$TARGET" in
    baseline)
        build_one baseline
        ;;
    baseline-clang16)
        build_one baseline-clang16
        ;;
    uno)
        build_one uno
        ;;
    all)
        build_one baseline
        build_one uno
        ;;
    *)
        echo "Usage: $0 [baseline|baseline-clang16|uno|all]" >&2
        exit 2
        ;;
esac

# Build author's microbenchmark userspace binary once using generated UAPI headers
if [ -f /atc24/test.c ]; then
    echo "=== Building author microbenchmark binary /work/build/test ==="
    gcc -I"$WORK_DIR/build/baseline/usr/include" -O2 -pipe -std=gnu11 -o "$WORK_DIR/build/test" /atc24/test.c
    ls -lh "$WORK_DIR/build/test"
fi
