#!/usr/bin/env bash
set -euo pipefail

# Master runner for Stages 3 and 4 inside the outer uno-kprobe:latest container.
# Assumes Stages 1 & 2 already verified build/{baseline,uno}, guest/rootfs.ext4,
# and results/evidence/probe_point_{baseline,uno}.json.

WORK_DIR="${WORK_DIR:-/work}"
EV_DIR="$WORK_DIR/results/evidence"
RES_DIR="$WORK_DIR/results"

BASE_OFF=$(jq -r '.offset_hex' "$EV_DIR/probe_point_baseline.json")
UNO_OFF=$(jq -r '.offset_hex' "$EV_DIR/probe_point_uno.json")
SYMBOL=$(jq -r '.symbol' "$EV_DIR/probe_point_baseline.json")
SYSCALL_NAME="${SYSCALL_NAME:-openat}"
ROUNDS="${ROUNDS:-10}"
BENCH_ITERS="${BENCH_ITERS:-50000}"
CPU_ID="${CPU_ID:-1}"

run_stage3() {
    for mode in baseline uno; do
        local off="$BASE_OFF"
        [ "$mode" = "uno" ] && off="$UNO_OFF"

        local task="$WORK_DIR/build/task_stage3_${mode}.sh"
        cat > "$task" <<EOF
#!/bin/bash
set -euo pipefail
export KERNEL_TAG="$mode"
export SYMBOL="$SYMBOL"
export OFFSET="$off"
export SYSCALL_NAME="$SYSCALL_NAME"
export ITERS_A=10000
export ITERS_B=50000
/work/scripts/run_experiment.sh verify-containers
EOF
        chmod +x "$task"
        echo "=== [Stage 3] Running container verification on $mode ($SYMBOL+$off) ==="
        "$WORK_DIR/scripts/run_guest.sh" "$mode" "$task" 2>&1 | tee "$EV_DIR/stage3_${mode}.console.log"
    done

    # Merge into results/container_counts.json
    python3 - "$EV_DIR" "$RES_DIR/container_counts.json" <<'PY'
import json, sys
from pathlib import Path

ev = Path(sys.argv[1])
out = Path(sys.argv[2])
merged = {}
for mode in ("baseline", "uno"):
    a_b = json.loads((ev / f"containers_{mode}_A_bench.json").read_text())
    b_b = json.loads((ev / f"containers_{mode}_B_bench.json").read_text())
    bpf = json.loads((ev / f"containers_{mode}_bpf.json").read_text())
    by_lbl = {t["label"]: t for t in bpf["targets"]}
    merged[mode] = {
        "symbol": bpf["symbol"],
        "offset": bpf["offset"],
        "kprobe_list": bpf["kprobe_list"],
        "A": {
            "total_calls": a_b["total_calls"],
            "ok_calls": a_b["ok_calls"],
            "fail_calls": a_b["fail_calls"],
            "cgroup_id": by_lbl["A"]["cgroup_id"],
            "cgroup_path": by_lbl["A"]["cgroup_path"],
            "bpf_hits": by_lbl["A"]["bpf_hits"],
        },
        "B": {
            "total_calls": b_b["total_calls"],
            "ok_calls": b_b["ok_calls"],
            "fail_calls": b_b["fail_calls"],
            "cgroup_id": by_lbl["B"]["cgroup_id"],
            "cgroup_path": by_lbl["B"]["cgroup_path"],
            "bpf_hits": by_lbl["B"]["bpf_hits"],
        },
    }
out.write_text(json.dumps(merged, indent=2) + "\n")
print(json.dumps(merged, indent=2))
PY
}

run_stage4() {
    rm -f "$RES_DIR/latency_rounds.csv" "$RES_DIR/raw/"*.csv "$RES_DIR/raw/"*.json
    for mode in baseline uno; do
        local off="$BASE_OFF"
        [ "$mode" = "uno" ] && off="$UNO_OFF"

        local task="$WORK_DIR/build/task_stage4_${mode}.sh"
        cat > "$task" <<EOF
#!/bin/bash
set -euo pipefail
export KERNEL_TAG="$mode"
export SYMBOL="$SYMBOL"
export OFFSET="$off"
export SYSCALL_NAME="$SYSCALL_NAME"
export ROUNDS="$ROUNDS"
export BENCH_ITERS="$BENCH_ITERS"
export CPU_ID="$CPU_ID"
/work/scripts/run_experiment.sh benchmark
EOF
        chmod +x "$task"
        echo "=== [Stage 4] Running $ROUNDS-round formal benchmark on $mode ($SYMBOL+$off) ==="
        "$WORK_DIR/scripts/run_guest.sh" "$mode" "$task" 2>&1 | tee "$EV_DIR/stage4_${mode}.console.log"
    done
}

STEP="${1:-all}"
case "$STEP" in
    stage3) run_stage3 ;;
    stage4) run_stage4 ;;
    all)
        run_stage3
        run_stage4
        ;;
    *)
        echo "Usage: $0 [stage3|stage4|all]" >&2
        exit 2
        ;;
esac
