#!/usr/bin/env bash
set -euo pipefail

# Master unattended background pipeline for VirtualFP extended eBPF experiments.
# Designed to run inside a detached tmux session (`virtualfp-exp`) on the host
# so the user can disconnect SSH safely and check progress later.
#
# Pipeline Steps:
#   Step 0: Wait for baseline-clang16 kernel build (`vfp-build-clang16`) to complete
#   Step 1: Rebuild src/{syscall_bench,trace_loader,syscall_trace.bpf.o} + guest/rootfs.ext4
#   Step 2: Run full-kernel trapless coverage analysis (Table 1/3) + 5-probe site discovery
#   Step 3: Exp 1 — Same-compiler clang-16 control (10 rounds C0/C1)
#   Step 4: Exp 2 — Multi-probe eBPF scaling (N = 0, 1, 3, 5 probes x 5 rounds x 3 kernels)
#   Step 5: Exp 3 — Multi-container throughput (C = 2, 4 containers x OFF/ON x 3 rounds x 3 kernels)
#   Step 6: Exp 4 — Mini-LEBench static overhead (7 syscalls x 5 rounds x 3 kernels)
#   Step 7: Generate all 10 Demo charts via virtualfp-plot:latest

WORK_DIR="/home/chia/VirtualFP"
RES_DIR="$WORK_DIR/results"
EV_DIR="$RES_DIR/evidence"
LOG_FILE="$RES_DIR/extended_pipeline.log"
STATUS_FILE="$RES_DIR/pipeline_status.txt"

mkdir -p "$RES_DIR/raw" "$EV_DIR"

log() {
    local msg="[$(date '+%Y-%m-%d %H:%M:%S')] $*"
    echo "$msg" | tee -a "$LOG_FILE"
}

set_status() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*" > "$STATUS_FILE"
    log "STATUS: $*"
}

run_in_guest() {
    local kernel_mode="$1"
    local exp_mode="$2"
    local extra_env="${3:-}"
    local task_host="$WORK_DIR/build/task_ext_${exp_mode}_${kernel_mode}.sh"
    local task_guest="/work/build/task_ext_${exp_mode}_${kernel_mode}.sh"
    local console_log="$EV_DIR/ext_${exp_mode}_${kernel_mode}.console.log"

    cat > "$task_host" <<EOF
#!/bin/bash
set -euo pipefail
export KERNEL_TAG="$kernel_mode"
$extra_env
/work/scripts/run_extended_guest.sh "$exp_mode"
EOF
    chmod +x "$task_host"

    log "Launching QEMU/KVM guest: kernel=$kernel_mode mode=$exp_mode"
    docker run --rm --device=/dev/kvm -v "$WORK_DIR:/work" uno-kprobe:latest \
        /work/scripts/run_guest.sh "$kernel_mode" "$task_guest" \
        2>&1 | tee "$console_log" >> "$LOG_FILE"
}

trap 'set_status "FAILED at line $LINENO (check $LOG_FILE)"' ERR

# ---------------------------------------------------------------------------
# Step 0: Wait for unmodified clang-16 kernel build to complete
# ---------------------------------------------------------------------------
set_status "Step 0/7: Waiting for vfp-build-clang16 kernel build to finish"
while docker ps --format '{{.Names}}' | grep -qx 'vfp-build-clang16'; do
    log "vfp-build-clang16 still running... waiting 20s"
    sleep 20
done

if [ ! -f "$WORK_DIR/build/baseline-clang16/arch/x86/boot/bzImage" ] || [ ! -f "$WORK_DIR/build/baseline-clang16/vmlinux" ]; then
    log "ERROR: baseline-clang16 artifacts missing after build! Check $WORK_DIR/kernel-build-clang16.log"
    exit 1
fi
log "Step 0 complete: baseline-clang16 bzImage & vmlinux ready."

# ---------------------------------------------------------------------------
# Step 1: Rebuild upgraded trace_loader + syscall_bench + guest/rootfs.ext4
# ---------------------------------------------------------------------------
set_status "Step 1/7: Rebuilding src binaries, virtualfp-bench:latest, and guest/rootfs.ext4"
chmod +x "$WORK_DIR/scripts/run_extended_guest.sh" "$WORK_DIR/scripts/analyze_kprobe_coverage.py" "$WORK_DIR/scripts/find_multiprobe_sites.py"
cd "$WORK_DIR"
./scripts/build_guest_rootfs.sh 2>&1 | tee -a "$LOG_FILE"
log "Step 1 complete: rootfs & container image updated."

# ---------------------------------------------------------------------------
# Step 2: Full-kernel coverage analysis (Table 1/3) & 5-probe site discovery
# ---------------------------------------------------------------------------
set_status "Step 2/7: Scanning vmlinux coverage (Table 1/3) and extracting 5 probe sites per kernel"
python3 "$WORK_DIR/scripts/find_multiprobe_sites.py" "$WORK_DIR" baseline baseline-clang16 uno 2>&1 | tee -a "$LOG_FILE"
python3 "$WORK_DIR/scripts/analyze_kprobe_coverage.py" "$WORK_DIR" 2>&1 | tee -a "$LOG_FILE"
log "Step 2 complete: coverage JSON and multiprobe site JSONs ready."

# Plot intermediate Phase A charts immediately (compile_to_runtime + kprobe_coverage)
docker run --rm -u 1000:1000 -v "$WORK_DIR:/work" virtualfp-plot:latest \
    python3 /work/scripts/plot.py --results-dir /work/results 2>&1 | tee -a "$LOG_FILE"

# ---------------------------------------------------------------------------
# Step 3: Exp 1 — Same-compiler clang-16 control (10 rounds C0/C1)
# ---------------------------------------------------------------------------
set_status "Step 3/7: Running Exp 1 (baseline-clang16 10-round C0/C1 control)"
rm -f "$RES_DIR/clang16_rounds.csv"
run_in_guest "baseline-clang16" "clang16-control" "export CLANG16_ROUNDS=10 BENCH_ITERS=50000 CPU_ID=1"
log "Step 3 complete: results/clang16_rounds.csv populated."

# ---------------------------------------------------------------------------
# Step 4: Exp 2 — Multi-probe eBPF scaling (N = 0, 1, 3, 5 across 3 kernels)
# ---------------------------------------------------------------------------
set_status "Step 4/7: Running Exp 2 (multi-probe N=0,1,3,5 on baseline, baseline-clang16, uno)"
rm -f "$RES_DIR/multiprobe_rounds.csv"
for k in baseline baseline-clang16 uno; do
    set_status "Step 4/7: Multi-probe eBPF benchmark on $k"
    run_in_guest "$k" "multiprobe" "export ROUNDS=5 BENCH_ITERS=50000 CPU_ID=1"
done
log "Step 4 complete: results/multiprobe_rounds.csv populated."

# ---------------------------------------------------------------------------
# Step 5: Exp 3 — Multi-container concurrent throughput (2 & 4 containers)
# ---------------------------------------------------------------------------
set_status "Step 5/7: Running Exp 3 (multi-container 2/4 throughput on baseline, baseline-clang16, uno)"
rm -f "$RES_DIR/throughput_rounds.csv"
for k in baseline baseline-clang16 uno; do
    set_status "Step 5/7: Multi-container throughput on $k"
    run_in_guest "$k" "throughput" "export TP_ROUNDS=3 TP_ITERS=50000"
done
log "Step 5 complete: results/throughput_rounds.csv populated."

# ---------------------------------------------------------------------------
# Step 6: Exp 4 — Mini-LEBench unprobed static overhead (7 syscalls x 3 kernels)
# ---------------------------------------------------------------------------
set_status "Step 6/7: Running Exp 4 (Mini-LEBench 7 syscalls on baseline, baseline-clang16, uno)"
rm -f "$RES_DIR/mini_lebench_static.csv"
for k in baseline baseline-clang16 uno; do
    set_status "Step 6/7: Mini-LEBench static overhead on $k"
    run_in_guest "$k" "mini-lebench" "export MINI_ROUNDS=5 MINI_ITERS=20000 CPU_ID=1"
done
log "Step 6 complete: results/mini_lebench_static.csv populated."

# ---------------------------------------------------------------------------
# Step 7: Generate ALL 10 Demo charts via virtualfp-plot:latest
# ---------------------------------------------------------------------------
set_status "Step 7/7: Generating all 10 Demo charts via virtualfp-plot:latest"
docker run --rm -u 1000:1000 -v "$WORK_DIR:/work" virtualfp-plot:latest \
    python3 /work/scripts/plot.py --results-dir /work/results 2>&1 | tee -a "$LOG_FILE"

set_status "ALL DONE! All experiments & 10 charts completed successfully."
log "=== Extended VirtualFP Pipeline FINISHED ==="
