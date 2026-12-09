#!/usr/bin/env bash
set -euo pipefail

# Runs INSIDE the QEMU guest for Item 2: Mid-Function Deep Observability,
# In-Kernel log2 Histograms, and Mini-Opensnoop RingBuf Streaming.
#
# Modes:
#   smoke      : Quick functional verification (branch demo + fentry/fexit + batched/wakeup RingBuf)
#   branch-demo: Simultaneous 3-container RCU-fast vs -ECHILD REF-walk vs -ENOENT observability demo
#   bench      : 5-round latency & RingBuf delivery benchmark (off, fentry_fexit, midfunc_hist, rb_batched, rb_wakeup)
#   drop-sweep : 2-container 100k-event RingBuf drop-rate sweep across 16KB..4096KB
#   all        : Run branch-demo + bench + drop-sweep in one guest session

EXP_MODE="${1:?Usage: $0 <smoke|branch-demo|bench|drop-sweep|all>}"
KERNEL_TAG="${KERNEL_TAG:-baseline-clang16}"
CPU_ID="${CPU_ID:-1}"
WARMUP="${WARMUP:-1000}"
ITERS="${ITERS:-30000}"
ROUNDS="${ROUNDS:-5}"

WORK_DIR="/work"
RES_DIR="$WORK_DIR/results"
EV_DIR="$RES_DIR/evidence"
RAW_DIR="$RES_DIR/raw"
BENCH_IMAGE="virtualfp-bench:latest"

mkdir -p "$RAW_DIR" "$EV_DIR"

cp "$WORK_DIR/src/midfunc_observe/midfunc_loader" /tmp/midfunc_loader
cp "$WORK_DIR/src/midfunc_observe/midfunc_observe.bpf.o" /tmp/midfunc_observe.bpf.o
cp "$WORK_DIR/src/midfunc_observe/open_workload" /tmp/open_workload
chmod +x /tmp/midfunc_loader /tmp/open_workload

LOADER_BIN="/tmp/midfunc_loader"
BPF_OBJ="/tmp/midfunc_observe.bpf.o"
WL_BIN="/tmp/open_workload"

SITES_JSON="$EV_DIR/midfunc_sites_${KERNEL_TAG}.json"
RCU_PROBE=$(jq -r '.branches.rcu_fast.probe_spec' "$SITES_JSON")
REF_PROBE=$(jq -r '.branches.ref_unlazy.probe_spec' "$SITES_JSON")
EST_PROBE=$(jq -r '.branches.estale_retry.probe_spec' "$SITES_JSON")
ND_OFF=$(jq -r '.nd_name_offset' "$SITES_JSON")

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

run_loader_pinned() {
    if command -v taskset >/dev/null 2>&1; then
        taskset -c 0 "$LOADER_BIN" "$@" &
    else
        "$LOADER_BIN" "$@" &
    fi
}

# ---------------------------------------------------------------------------
# 1. Simultaneous 3-Container VFS Branch & In-Kernel Histogram Demo
# ---------------------------------------------------------------------------
run_branch_demo() {
    local it_a="${1:-10000}"
    local it_b="${2:-5000}"
    local it_c="${3:-3000}"
    local out_json="$EV_DIR/midfunc_branch_demo_${KERNEL_TAG}.json"

    echo "=== [branch-demo] Kernel=$KERNEL_TAG (A=$it_a RCU, B=$it_b REF/proc, C=$it_c ENOENT) ==="
    local sdir="/tmp/sync_mdemo_$$"
    rm -rf "$sdir"
    mkdir -p "$sdir"

    for c in vfp_mf_a vfp_mf_b vfp_mf_c; do
        docker rm -f "$c" >/dev/null 2>&1 || true
    done

    docker run -d --name vfp_mf_a --network none --tmpfs /bench:rw \
        -v "$WL_BIN:/bin/open_workload:ro" -v "$sdir:/sync" \
        --entrypoint /bin/open_workload "$BENCH_IMAGE" \
        --mode rcu --path /bench/fast_target --label rcu_fast \
        --warmup 500 --iters "$it_a" \
        --ready-file /sync/a.ready --go-file /sync/go --done-dir /sync/a.done \
        --release-file /sync/release --summary-out /sync/a_sum.json >/dev/null

    docker run -d --name vfp_mf_b --network none --tmpfs /bench:rw \
        -v "$WL_BIN:/bin/open_workload:ro" -v "$sdir:/sync" \
        --entrypoint /bin/open_workload "$BENCH_IMAGE" \
        --mode create --path /bench/create_ref --label ref_fallback \
        --warmup 500 --iters "$it_b" \
        --ready-file /sync/b.ready --go-file /sync/go --done-dir /sync/b.done \
        --release-file /sync/release --summary-out /sync/b_sum.json >/dev/null

    docker run -d --name vfp_mf_c --network none --tmpfs /bench:rw \
        -v "$WL_BIN:/bin/open_workload:ro" -v "$sdir:/sync" \
        --entrypoint /bin/open_workload "$BENCH_IMAGE" \
        --mode enoent --path /bench/missing_secret --label err_enoent \
        --warmup 500 --iters "$it_c" \
        --ready-file /sync/c.ready --go-file /sync/go --done-dir /sync/c.done \
        --release-file /sync/release --summary-out /sync/c_sum.json >/dev/null

    wait_for_path "$sdir/a.ready"
    wait_for_path "$sdir/b.ready"
    wait_for_path "$sdir/c.ready"

    local pid_a pid_b pid_c
    pid_a=$(docker inspect --format '{{.State.Pid}}' vfp_mf_a)
    pid_b=$(docker inspect --format '{{.State.Pid}}' vfp_mf_b)
    pid_c=$(docker inspect --format '{{.State.Pid}}' vfp_mf_c)

    run_loader_pinned \
        --bpf "$BPF_OBJ" \
        --mode midfunc \
        --rcu-probe "$RCU_PROBE" \
        --ref-probe "$REF_PROBE" \
        --estale-probe "$EST_PROBE" \
        --nd-name-off "$ND_OFF" \
        --rb-mode batched \
        --rb-kb 4096 \
        --poll-ms 1 \
        --sample-events 12 \
        --pid "rcu_fast:$pid_a" \
        --pid "ref_fallback:$pid_b" \
        --pid "err_enoent:$pid_c" \
        --wait-opt-ms 600 \
        --ready-file "$sdir/bpf.ready" \
        --stop-file "$sdir/bpf.stop" \
        --out-json "$out_json"
    local lpid=$!

    wait_for_path "$sdir/bpf.ready"
    touch "$sdir/go"

    wait_for_path "$sdir/a.done"
    wait_for_path "$sdir/b.done"
    wait_for_path "$sdir/c.done"

    touch "$sdir/bpf.stop"
    wait "$lpid"

    touch "$sdir/release"
    docker wait vfp_mf_a vfp_mf_b vfp_mf_c >/dev/null
    cp "$sdir/a_sum.json" "$EV_DIR/midfunc_demo_a_${KERNEL_TAG}.json"
    cp "$sdir/b_sum.json" "$EV_DIR/midfunc_demo_b_${KERNEL_TAG}.json"
    cp "$sdir/c_sum.json" "$EV_DIR/midfunc_demo_c_${KERNEL_TAG}.json"

    for c in vfp_mf_a vfp_mf_b vfp_mf_c; do
        docker rm -f "$c" >/dev/null 2>&1 || true
    done
    rm -rf "$sdir"

    jq -c '.targets[] | {label, total_opens, rcu_fast_opens, ref_fallback_opens, error_opens, kernel_mean_ns, kernel_hist_p50_ns, last_filename, last_open_flag, last_err_code}' "$out_json"
    jq -c '.kprobes' "$out_json"
    jq -c '.sample_events[:3]' "$out_json"
}

# ---------------------------------------------------------------------------
# 2. Controlled Single-Container Benchmark: fentry+fexit vs MidFunc Hist vs RingBuf
# ---------------------------------------------------------------------------
run_one_bench_case() {
    local cfg_name="$1"
    local mode="$2"        # off | fentry_fexit | midfunc
    local rb_mode="$3"     # none | batched | wakeup
    local rb_kb="$4"
    local poll_ms="$5"
    local round="$6"
    local iters="$7"

    local sdir="/tmp/sync_mb_${cfg_name}_r${round}_$$"
    rm -rf "$sdir"
    mkdir -p "$sdir"

    local cname="vfp_mb_${cfg_name}_r${round}"
    docker rm -f "$cname" >/dev/null 2>&1 || true

    local sum_json="$RAW_DIR/mf_${cfg_name}_${KERNEL_TAG}_r${round}_bench.json"
    local bpf_json="$RAW_DIR/mf_${cfg_name}_${KERNEL_TAG}_r${round}_bpf.json"
    rm -f "$sum_json" "$bpf_json"

    docker run -d --name "$cname" --network none \
        --cpuset-cpus "$CPU_ID" --tmpfs /bench:rw \
        -v "$WL_BIN:/bin/open_workload:ro" -v "$sdir:/sync" \
        --entrypoint /bin/open_workload "$BENCH_IMAGE" \
        --mode rcu --path /bench/fast_target --label "${cfg_name}_r${round}" \
        --warmup "$WARMUP" --iters "$iters" --cpu "$CPU_ID" \
        --ready-file /sync/w.ready --go-file /sync/go --done-dir /sync/w.done \
        --release-file /sync/release --summary-out /sync/w_sum.json >/dev/null

    wait_for_path "$sdir/w.ready"
    local pid
    pid=$(docker inspect --format '{{.State.Pid}}' "$cname")

    local lpid=""
    if [ "$mode" != "off" ]; then
        run_loader_pinned \
            --bpf "$BPF_OBJ" \
            --mode "$mode" \
            --rcu-probe "$RCU_PROBE" \
            --ref-probe "$REF_PROBE" \
            --estale-probe "$EST_PROBE" \
            --nd-name-off "$ND_OFF" \
            --rb-mode "$rb_mode" \
            --rb-kb "$rb_kb" \
            --poll-ms "$poll_ms" \
            --sample-events 4 \
            --pid "worker:$pid" \
            --wait-opt-ms 600 \
            --ready-file "$sdir/bpf.ready" \
            --stop-file "$sdir/bpf.stop" \
            --out-json "$bpf_json"
        lpid=$!
        wait_for_path "$sdir/bpf.ready"
    fi

    touch "$sdir/go"
    wait_for_path "$sdir/w.done"

    if [ -n "$lpid" ]; then
        touch "$sdir/bpf.stop"
        wait "$lpid"
    fi

    touch "$sdir/release"
    docker wait "$cname" >/dev/null
    cp "$sdir/w_sum.json" "$sum_json"
    docker rm -f "$cname" >/dev/null 2>&1 || true
    rm -rf "$sdir"

    B_OK=$(jq -r '.ok_calls' "$sum_json")
    B_FAIL=$(jq -r '.fail_calls' "$sum_json")
    B_P50=$(jq -r '.p50_ns' "$sum_json")
    B_P95=$(jq -r '.p95_ns' "$sum_json")
    B_MEAN=$(jq -r '.mean_ns' "$sum_json")
    B_HITS=0; B_KMEAN=0; B_KP50=0; B_RB_SUB=0; B_RB_DROP=0; B_RB_CONS=0; B_OPT=0
    if [ "$mode" != "off" ]; then
        B_HITS=$(jq -r '.targets[0].total_opens' "$bpf_json")
        B_KMEAN=$(jq -r '.targets[0].kernel_mean_ns' "$bpf_json")
        B_KP50=$(jq -r '.targets[0].kernel_hist_p50_ns' "$bpf_json")
        B_RB_SUB=$(jq -r '.global.rb_submitted' "$bpf_json")
        B_RB_DROP=$(jq -r '.global.rb_dropped' "$bpf_json")
        B_RB_CONS=$(jq -r '.global.rb_consumed' "$bpf_json")
        B_OPT=$(jq -r '[.kprobes[] | select(contains("[OPTIMIZED]"))] | length' "$bpf_json")
    fi

    B_STATUS="OK"
    if [ "$B_FAIL" != "0" ] || [ "$B_OK" != "$iters" ]; then
        B_STATUS="FAIL_SYSCALL"
    elif [ "$mode" != "off" ] && [ "$B_HITS" != "$iters" ]; then
        B_STATUS="FAIL_HITS(${B_HITS}!=${iters})"
    fi
}

run_bench() {
    local out_csv="$RES_DIR/midfunc_obs_rounds.csv"
    if [ ! -f "$out_csv" ]; then
        echo "kernel,config,mode,rb_mode,rb_kb,round,iters,ok_calls,bpf_opens,opt_probes,user_p50_ns,user_p95_ns,user_mean_ns,kernel_mean_ns,kernel_hist_p50_ns,rb_sub,rb_drop,rb_cons,status" > "$out_csv"
    fi

    for r in $(seq 1 "$ROUNDS"); do
        for spec in \
            "off:off:none:4096:1" \
            "fentry_fexit_hist:fentry_fexit:none:4096:1" \
            "midfunc_hist:midfunc:none:4096:1" \
            "midfunc_rb_batched:midfunc:batched:4096:1" \
            "midfunc_rb_wakeup:midfunc:wakeup:4096:1"; do
            local IFS=':'
            read -r cfg mode rbm kb pm <<< "$spec"
            IFS=$' \t\n'
            run_one_bench_case "$cfg" "$mode" "$rbm" "$kb" "$pm" "$r" "$ITERS"
            echo "$KERNEL_TAG,$cfg,$mode,$rbm,$kb,$r,$ITERS,$B_OK,$B_HITS,$B_OPT,$B_P50,$B_P95,$B_MEAN,$B_KMEAN,$B_KP50,$B_RB_SUB,$B_RB_DROP,$B_RB_CONS,$B_STATUS" >> "$out_csv"
            echo "[midfunc-bench] $KERNEL_TAG $cfg r=$r ($B_STATUS): user_p50=${B_P50}ns k_mean=${B_KMEAN}ns k_p50=${B_KP50}ns hits=$B_HITS opt=$B_OPT rb=$B_RB_SUB/$B_RB_CONS drop=$B_RB_DROP"
        done
    done
}

# ---------------------------------------------------------------------------
# 3. High-Frequency RingBuf Drop-Rate Sweep (2 concurrent containers = 100k events)
# ---------------------------------------------------------------------------
run_drop_sweep() {
    local out_csv="$RES_DIR/ringbuf_drop_sweep.csv"
    if [ ! -f "$out_csv" ]; then
        echo "kernel,rb_kb,poll_ms,round,total_opens,rb_sub,rb_drop,rb_cons,drop_pct,wall_ms,events_per_sec,status" > "$out_csv"
    fi

    local per_c=50000
    local poll_ms=5
    local sweep_rounds=3

    for r in $(seq 1 "$sweep_rounds"); do
        for kb in 16 64 256 1024 4096; do
            local sdir="/tmp/sync_drop_${kb}_r${r}_$$"
            rm -rf "$sdir"
            mkdir -p "$sdir"

            for c in vfp_dr_1 vfp_dr_2; do
                docker rm -f "$c" >/dev/null 2>&1 || true
            done

            docker run -d --name vfp_dr_1 --network none --tmpfs /bench:rw \
                -v "$WL_BIN:/bin/open_workload:ro" -v "$sdir:/sync" \
                --entrypoint /bin/open_workload "$BENCH_IMAGE" \
                --mode rcu --path /bench/fast1 --label dr1 \
                --warmup 500 --iters "$per_c" \
                --ready-file /sync/c1.ready --go-file /sync/go --done-dir /sync/c1.done \
                --release-file /sync/release --summary-out /sync/c1_sum.json >/dev/null

            docker run -d --name vfp_dr_2 --network none --tmpfs /bench:rw \
                -v "$WL_BIN:/bin/open_workload:ro" -v "$sdir:/sync" \
                --entrypoint /bin/open_workload "$BENCH_IMAGE" \
                --mode rcu --path /bench/fast2 --label dr2 \
                --warmup 500 --iters "$per_c" \
                --ready-file /sync/c2.ready --go-file /sync/go --done-dir /sync/c2.done \
                --release-file /sync/release --summary-out /sync/c2_sum.json >/dev/null

            wait_for_path "$sdir/c1.ready"
            wait_for_path "$sdir/c2.ready"
            local p1 p2
            p1=$(docker inspect --format '{{.State.Pid}}' vfp_dr_1)
            p2=$(docker inspect --format '{{.State.Pid}}' vfp_dr_2)

            local bpf_json="$RAW_DIR/drop_${KERNEL_TAG}_${kb}kb_r${r}.json"
            run_loader_pinned \
                --bpf "$BPF_OBJ" \
                --mode midfunc \
                --rcu-probe "$RCU_PROBE" \
                --ref-probe "$REF_PROBE" \
                --estale-probe "$EST_PROBE" \
                --nd-name-off "$ND_OFF" \
                --rb-mode batched \
                --rb-kb "$kb" \
                --poll-ms "$poll_ms" \
                --sample-events 2 \
                --pid "dr1:$p1" \
                --pid "dr2:$p2" \
                --wait-opt-ms 600 \
                --ready-file "$sdir/bpf.ready" \
                --stop-file "$sdir/bpf.stop" \
                --out-json "$bpf_json"
            local lpid=$!

            wait_for_path "$sdir/bpf.ready"
            local t0 t1
            t0=$(date +%s%N)
            touch "$sdir/go"
            wait_for_path "$sdir/c1.done"
            wait_for_path "$sdir/c2.done"
            t1=$(date +%s%N)

            touch "$sdir/bpf.stop"
            wait "$lpid"
            touch "$sdir/release"
            docker wait vfp_dr_1 vfp_dr_2 >/dev/null
            docker rm -f vfp_dr_1 vfp_dr_2 >/dev/null 2>&1 || true
            rm -rf "$sdir"

            local wall_ns=$((t1 - t0))
            local wall_ms
            wall_ms=$(awk "BEGIN {printf \"%.2f\", $wall_ns / 1000000.0}")
            local tot_op sub drop cons dpct eps st
            tot_op=$(jq -r '[.targets[].total_opens] | add' "$bpf_json")
            sub=$(jq -r '.global.rb_submitted' "$bpf_json")
            drop=$(jq -r '.global.rb_dropped' "$bpf_json")
            cons=$(jq -r '.global.rb_consumed' "$bpf_json")
            dpct=$(jq -r '.global.rb_drop_pct' "$bpf_json")
            eps=$(awk "BEGIN {printf \"%.1f\", ($tot_op * 1000000000.0) / $wall_ns}")
            st="OK"
            [ "$tot_op" != "$((per_c * 2))" ] && st="FAIL_OPENS($tot_op)"

            echo "$KERNEL_TAG,$kb,$poll_ms,$r,$tot_op,$sub,$drop,$cons,$dpct,$wall_ms,$eps,$st" >> "$out_csv"
            echo "[drop-sweep] $KERNEL_TAG rb=${kb}KB poll=${poll_ms}ms r=$r ($st): opens=$tot_op sub=$sub drop=$drop (${dpct}%) cons=$cons rate=${eps}/s"
        done
    done
}

start_docker_in_guest

case "$EXP_MODE" in
    smoke)
        run_branch_demo 1000 500 300
        for spec in \
            "fentry_fexit_hist:fentry_fexit:none:4096:1" \
            "midfunc_hist:midfunc:none:4096:1" \
            "midfunc_rb_batched:midfunc:batched:4096:1" \
            "midfunc_rb_wakeup:midfunc:wakeup:4096:1"; do
            IFS=':' read -r cfg mode rbm kb pm <<< "$spec"
            run_one_bench_case "smk_${cfg}" "$mode" "$rbm" "$kb" "$pm" 1 1000
            echo "  [smoke $cfg] $B_STATUS user_p50=${B_P50}ns k_mean=${B_KMEAN}ns k_p50=${B_KP50}ns hits=$B_HITS opt=$B_OPT rb=$B_RB_SUB/$B_RB_CONS drop=$B_RB_DROP"
        done
        ;;
    branch-demo)
        run_branch_demo 10000 5000 3000
        ;;
    bench)
        run_bench
        ;;
    drop-sweep)
        run_drop_sweep
        ;;
    all)
        run_branch_demo 10000 5000 3000
        run_bench
        run_drop_sweep
        ;;
    *)
        echo "Unknown mode: $EXP_MODE" >&2
        exit 2
        ;;
esac
