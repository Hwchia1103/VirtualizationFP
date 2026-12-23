#!/usr/bin/env bash
set -euo pipefail

ACTION="${1:-run}"  # run | plot
WORK_DIR="/home/chia/VirtualFP"
RES_DIR="$WORK_DIR/results"
EV_DIR="$RES_DIR/evidence"
LOG_FILE="$RES_DIR/uno_vuln_pipeline.log"

mkdir -p "$RES_DIR/raw" "$EV_DIR"

log() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*" | tee -a "$LOG_FILE"
}

run_in_guest() {
    local kernel_mode="$1"
    local task_host="$WORK_DIR/build/task_vuln_${kernel_mode}.sh"
    local task_guest="/work/build/task_vuln_${kernel_mode}.sh"
    local console_log="$EV_DIR/vuln_${kernel_mode}.console.log"

    cat > "$task_host" <<EOF
#!/bin/bash
set -euo pipefail
export KERNEL_TAG="$kernel_mode"
/work/scripts/run_uno_vuln_guest.sh
EOF
    chmod +x "$task_host"

    log "Launching QEMU/KVM guest: kernel=$kernel_mode (uno_vuln_guard)"
    docker run --rm --device=/dev/kvm -v "$WORK_DIR:/work" uno-kprobe:latest \
        /work/scripts/run_guest.sh "$kernel_mode" "$task_guest" \
        2>&1 | tee "$console_log" >> "$LOG_FILE"
}

case "$ACTION" in
    run)
        rm -f "$RES_DIR/uno_vuln_toctou_trials.csv" "$RES_DIR/uno_vuln_guard_overhead_rounds.csv"
        run_in_guest "baseline-clang16"
        run_in_guest "uno"
        ;;
    plot)
        docker run --rm -u "$(id -u):$(id -g)" -v "$WORK_DIR:/work" virtualfp-plot:latest \
            python3 /work/scripts/plot_uno_vuln_guard.py --results-dir /work/results 2>&1 | tee -a "$LOG_FILE"
        ;;
    *)
        echo "Usage: $0 <run|plot>" >&2
        exit 2
        ;;
esac
