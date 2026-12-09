#!/usr/bin/env bash
set -euo pipefail

ACTION="${1:-run}"  # smoke | run | plot
WORK_DIR="/home/chia/VirtualFP"
RES_DIR="$WORK_DIR/results"
EV_DIR="$RES_DIR/evidence"
LOG_FILE="$RES_DIR/midfunc_pipeline.log"

mkdir -p "$RES_DIR/raw" "$EV_DIR"

log() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*" | tee -a "$LOG_FILE"
}

run_in_guest() {
    local kernel_mode="$1"
    local exp_mode="$2"
    local extra_env="${3:-}"
    local task_host="$WORK_DIR/build/task_mf_${exp_mode}_${kernel_mode}.sh"
    local task_guest="/work/build/task_mf_${exp_mode}_${kernel_mode}.sh"
    local console_log="$EV_DIR/mf_${exp_mode}_${kernel_mode}.console.log"

    cat > "$task_host" <<EOF
#!/bin/bash
set -euo pipefail
export KERNEL_TAG="$kernel_mode"
$extra_env
/work/scripts/run_midfunc_guest.sh "$exp_mode"
EOF
    chmod +x "$task_host"

    log "Launching QEMU/KVM guest: kernel=$kernel_mode mode=$exp_mode"
    docker run --rm --device=/dev/kvm -v "$WORK_DIR:/work" uno-kprobe:latest \
        /work/scripts/run_guest.sh "$kernel_mode" "$task_guest" \
        2>&1 | tee "$console_log" >> "$LOG_FILE"
}

case "$ACTION" in
    smoke)
        log "=== Running Mid-Function Deep Observability Smoke Test ==="
        for k in baseline-clang16 uno; do
            run_in_guest "$k" "smoke" "export CPU_ID=1 WARMUP=200"
        done
        log "=== Mid-Function Smoke Test Finished ==="
        ;;
    run)
        log "=== Running Full Mid-Function Deep Observability & RingBuf Suite ==="
        rm -f "$RES_DIR/midfunc_obs_rounds.csv" "$RES_DIR/ringbuf_drop_sweep.csv"
        for k in baseline-clang16 uno; do
            run_in_guest "$k" "all" "export ROUNDS=5 ITERS=30000 CPU_ID=1 WARMUP=1000"
        done
        log "=== Full Mid-Function Suite Finished ==="
        ;;
    plot)
        log "=== Generating Mid-Function Observability & RingBuf Charts ==="
        docker run --rm -u "$(id -u):$(id -g)" -v "$WORK_DIR:/work" virtualfp-plot:latest \
            python3 /work/scripts/plot_midfunc.py --results-dir /work/results 2>&1 | tee -a "$LOG_FILE"
        ;;
    *)
        echo "Usage: $0 <smoke|run|plot>" >&2
        exit 2
        ;;
esac
