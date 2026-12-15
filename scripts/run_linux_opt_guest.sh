#!/usr/bin/env bash
set -euo pipefail

# Runs INSIDE the QEMU guest to benchmark all 5 Linux Kprobe optimization states
# inside the single function __x64_sys_pread64() (1x per pread64 syscall):
#   1. jump_opt           : Boosting OK + Jump-Opt OK (0 traps, 0xe9 jmp)
#   2. boost_only_bb_jump : Boosting OK + Jump-Opt FAIL (<5B before BB jump target)
#   3. boost_only_next_nb : Boosting OK + Jump-Opt FAIL (<5B window hits non-boostable js)
#   4. nonboost_emul      : Boosting FAIL (callq 0xe8, 1 trap + int3_emulate_call)
#   5. no_opt_double_trap : Boosting FAIL + Non-emul (Grp3 0xf6, 2 traps #BP + single-step)
#
# Measured under both kprobe_empty (pure probe cost, Paper Table 4 analogue)
# and kprobe_cgroup_hash (container cgroup v2 counting).

EXP_MODE="${1:-run}"  # smoke | run
KERNEL_TAG="${KERNEL_TAG:-baseline-clang16}"
CPU_ID="${CPU_ID:-1}"
WARMUP="${WARMUP:-2000}"
ITERS="${ITERS:-50000}"
ROUNDS="${ROUNDS:-5}"

WORK_DIR="/work"
RES_DIR="$WORK_DIR/results"
EV_DIR="$RES_DIR/evidence"
RAW_DIR="$RES_DIR/raw"
BENCH_IMAGE="virtualfp-bench:latest"

mkdir -p "$RAW_DIR" "$EV_DIR"

cp "$WORK_DIR/src/hook_spectrum/spectrum_loader" /tmp/spectrum_loader
cp "$WORK_DIR/src/hook_spectrum/ebpf_spectrum.bpf.o" /tmp/ebpf_spectrum.bpf.o
chmod +x /tmp/spectrum_loader
LOADER_BIN="/tmp/spectrum_loader"
BPF_OBJ="/tmp/ebpf_spectrum.bpf.o"

start_docker_in_guest() {
    if docker info >/dev/null 2>&1; then
        return 0
    fi
    echo "[guest] Starting containerd and dockerd..."
    mkdir -p /var/lib/docker /run/containerd /var/log
    containerd >/var/log/containerd.log 2>&1 &
    for _ in $(seq 1 50); do
        [ -S /run/containerd/containerd.sock ] && break
        sleep 0.2
    done
    dockerd \
        --containerd=/run/containerd/containerd.sock \
        --storage-driver=overlay2 \
        --exec-opt native.cgroupdriver=cgroupfs \
        --iptables=false \
        --ip-masq=false \
        --bridge=none \
        >/var/log/dockerd.log 2>&1 &
    for _ in $(seq 1 100); do
        docker info >/dev/null 2>&1 && break
        sleep 0.2
    done
    if ! docker info >/dev/null 2>&1; then
        echo "ERROR: dockerd failed to start" >&2
        tail -n 40 /var/log/dockerd.log >&2 || true
        exit 1
    fi
    if ! docker image inspect "$BENCH_IMAGE" >/dev/null 2>&1; then
        docker load -i "$WORK_DIR/guest/virtualfp-bench.tar"
    fi
}

wait_for_path() {
    local p="$1"
    local max_iters="${2:-6000}"
    for _ in $(seq 1 "$max_iters"); do
        [ -e "$p" ] && return 0
        sleep 0.01
    done
    echo "ERROR: timed out waiting for $p" >&2
    return 1
}

get_state_probe() {
    local state="$1"
    case "${KERNEL_TAG}:${state}" in
        baseline-clang16:jump_opt)           echo "__x64_sys_pread64+0x1e" ;;
        uno:jump_opt)                        echo "__x64_sys_pread64+0x1e" ;;
        baseline-clang16:boost_only_bb_jump) echo "__x64_sys_pread64+0x6c" ;;
        uno:boost_only_bb_jump)              echo "__x64_sys_pread64+0x8f" ;;
        baseline-clang16:boost_only_next_nb) echo "__x64_sys_pread64+0x37" ;;
        uno:boost_only_next_nb)              echo "__x64_sys_pread64+0x37" ;;
        baseline-clang16:nonboost_emul)      echo "__x64_sys_pread64+0x67" ;;
        uno:nonboost_emul)                   echo "__x64_sys_pread64+0x85" ;;
        baseline-clang16:no_opt_double_trap) echo "__x64_sys_pread64+0x54" ;;
        uno:no_opt_double_trap)              echo "__x64_sys_pread64+0x68" ;;
        *) echo "ERROR: unknown state ${KERNEL_TAG}:${state}" >&2; exit 1 ;;
    esac
}

run_one_case() {
    local tag="$1"
    local bpf_mode="$2"
    local probe_spec="$3"
    local round="$4"
    local iters="$5"

    local sync_dir="/tmp/sync_lo_${tag}_r${round}_$$"
    rm -rf "$sync_dir"
    mkdir -p "$sync_dir"

    local cname="vfp_lo_${tag}_r${round}"
    docker rm -f "$cname" >/dev/null 2>&1 || true

    local sum_json="$RAW_DIR/lo_${tag}_${KERNEL_TAG}_r${round}_bench.json"
    local bpf_json="$RAW_DIR/lo_${tag}_${KERNEL_TAG}_r${round}_bpf.json"
    rm -f "$sum_json" "$bpf_json"

    docker run -d --name "$cname" \
        --network none \
        --cpuset-cpus "$CPU_ID" \
        --tmpfs /bench:rw \
        -v "$sync_dir:/sync" \
        "$BENCH_IMAGE" \
        --syscall read \
        --path /bench/target \
        --warmup "$WARMUP" \
        --iters "$iters" \
        --cpu "$CPU_ID" \
        --label "lo_${tag}_r${round}" \
        --ready-file /sync/bench.ready \
        --go-file /sync/go \
        --done-dir /sync/bench.done \
        --release-file /sync/release \
        --summary-out /sync/bench_summary.json >/dev/null

    wait_for_path "$sync_dir/bench.ready"
    local pid
    pid=$(docker inspect --format '{{.State.Pid}}' "$cname")

    local loader_pid=""
    if [ "$bpf_mode" != "off" ]; then
        local args=(
            --bpf "$BPF_OBJ"
            --mode "$bpf_mode"
            --pid "worker:$pid"
            --probe "$probe_spec"
            --wait-opt-ms 600
            --ready-file "$sync_dir/bpf.ready"
            --stop-file "$sync_dir/bpf.stop"
            --out-json "$bpf_json"
        )
        if command -v taskset >/dev/null 2>&1; then
            taskset -c 0 "$LOADER_BIN" "${args[@]}" &
        else
            "$LOADER_BIN" "${args[@]}" &
        fi
        loader_pid=$!
        wait_for_path "$sync_dir/bpf.ready"
    fi

    touch "$sync_dir/go"
    wait_for_path "$sync_dir/bench.done"

    if [ -n "$loader_pid" ]; then
        touch "$sync_dir/bpf.stop"
        wait "$loader_pid"
    fi

    touch "$sync_dir/release"
    docker wait "$cname" >/dev/null
    cp "$sync_dir/bench_summary.json" "$sum_json"
    docker rm -f "$cname" >/dev/null 2>&1 || true
    rm -rf "$sync_dir"

    R_OK=$(jq -r '.ok_calls' "$sum_json")
    R_FAIL=$(jq -r '.fail_calls' "$sum_json")
    R_P50=$(jq -r '.p50_ns' "$sum_json")
    R_P95=$(jq -r '.p95_ns' "$sum_json")
    R_MEAN=$(jq -r '.mean_ns' "$sum_json")
    R_HITS=0
    R_OPT=0
    R_KLIST=""

    if [ "$bpf_mode" != "off" ]; then
        R_HITS=$(jq -r '.targets[0].bpf_hits' "$bpf_json")
        R_OPT=$(jq -r '[.probes[].kprobe_list | select(contains("[OPTIMIZED]"))] | length' "$bpf_json")
        R_KLIST=$(jq -r '.kprobe_list' "$bpf_json" | tr ',' ';')
    fi

    R_STATUS="OK"
    if [ "$R_FAIL" != "0" ] || [ "$R_OK" != "$iters" ]; then
        R_STATUS="FAIL_SYSCALL"
    elif [ "$bpf_mode" = "kprobe_cgroup_hash" ] && [ "$R_HITS" != "$iters" ]; then
        R_STATUS="FAIL_HITS(${R_HITS}!=${iters})"
    fi
}

start_docker_in_guest

CSV="$RES_DIR/linux_opt_tiers_rounds.csv"
if [ ! -f "$CSV" ]; then
    echo "kernel,state,handler,probe_spec,round,iters,ok_calls,fail_calls,bpf_hits,opt_count,p50_ns,p95_ns,mean_ns,status,kprobe_list" > "$CSV"
fi

STATES=(jump_opt boost_only_bb_jump boost_only_next_nb nonboost_emul no_opt_double_trap)

if [ "$EXP_MODE" = "smoke" ]; then
    ROUNDS=1
    ITERS=5000
    WARMUP=500
fi

echo "=== Linux Kprobe Optimization 5-State Experiment ($KERNEL_TAG, ROUNDS=$ROUNDS, ITERS=$ITERS) ==="

for r in $(seq 1 "$ROUNDS"); do
    # 1. OFF baseline in each interleaved round
    run_one_case "off" "off" "-" "$r" "$ITERS"
    echo "$KERNEL_TAG,off,off,-,$r,$ITERS,$R_OK,$R_FAIL,0,0,$R_P50,$R_P95,$R_MEAN,$R_STATUS," >> "$CSV"
    echo "[linux-opt] $KERNEL_TAG r=$r off                 : p50=${R_P50}ns p95=${R_P95}ns ($R_STATUS)"

    # 2. All 5 Linux kprobe optimization states under empty & cgroup_hash handlers
    for st in "${STATES[@]}"; do
        pspec=$(get_state_probe "$st")
        for h in kprobe_empty kprobe_cgroup_hash; do
            run_one_case "${st}_${h}" "$h" "$pspec" "$r" "$ITERS"
            echo "$KERNEL_TAG,$st,$h,$pspec,$r,$ITERS,$R_OK,$R_FAIL,$R_HITS,$R_OPT,$R_P50,$R_P95,$R_MEAN,$R_STATUS,$R_KLIST" >> "$CSV"
            echo "[linux-opt] $KERNEL_TAG r=$r $st ($h) [$pspec]: p50=${R_P50}ns opt=${R_OPT}/1 hits=$R_HITS ($R_STATUS) | $R_KLIST"
        done
    done
done

echo "=== Completed $KERNEL_TAG ==="
