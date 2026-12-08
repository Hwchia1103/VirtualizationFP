#!/usr/bin/env bash
set -euo pipefail

# Runs INSIDE the QEMU guest to execute extended VirtualFP experiments:
#   1. clang16-control : 10-round C0/C1 single-probe benchmark on unmodified clang-16 baseline
#   2. multiprobe      : N = 0, 1, 3, 5 non-boostable eBPF kprobes along openat() path
#   3. throughput      : C = 2, 4 concurrent containers with eBPF tracing OFF vs ON
#   4. mini-lebench    : Unprobed static overhead across 7 syscalls (getpid..mmap_munmap)

MODE="${1:?Usage: $0 <clang16-control|multiprobe|throughput|mini-lebench>}"
KERNEL_TAG="${KERNEL_TAG:-baseline}"
CPU_ID="${CPU_ID:-1}"
WARMUP="${WARMUP:-2000}"
BENCH_ITERS="${BENCH_ITERS:-50000}"
ROUNDS="${ROUNDS:-5}"
TP_ROUNDS="${TP_ROUNDS:-3}"
TP_ITERS="${TP_ITERS:-50000}"
MINI_ROUNDS="${MINI_ROUNDS:-5}"
MINI_ITERS="${MINI_ITERS:-20000}"

WORK_DIR="/work"
RES_DIR="$WORK_DIR/results"
EV_DIR="$RES_DIR/evidence"
BIN_DIR="/opt/virtualfp"
LOADER_BIN="$BIN_DIR/trace_loader"
BPF_OBJ="$BIN_DIR/syscall_trace.bpf.o"
BENCH_IMAGE="virtualfp-bench:latest"

mkdir -p "$RES_DIR/raw" "$EV_DIR"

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
        if docker info >/dev/null 2>&1; then
            break
        fi
        sleep 0.2
    done

    if ! docker info >/dev/null 2>&1; then
        echo "ERROR: dockerd failed to start inside guest" >&2
        tail -n 40 /var/log/dockerd.log >&2 || true
        exit 1
    fi

    if ! docker image inspect "$BENCH_IMAGE" >/dev/null 2>&1; then
        echo "[guest] Loading offline benchmark image /work/guest/virtualfp-bench.tar..."
        docker load -i "$WORK_DIR/guest/virtualfp-bench.tar"
    fi
}

wait_for_path() {
    local p="$1"
    local max_iters="${2:-6000}"
    for _ in $(seq 1 "$max_iters"); do
        if [ -e "$p" ]; then
            return 0
        fi
        sleep 0.01
    done
    echo "ERROR: timed out waiting for $p" >&2
    return 1
}

# ---------------------------------------------------------------------------
# 1. Same-compiler clang-16 control (C0 / C1, 10 rounds interleaved)
# ---------------------------------------------------------------------------
run_one_clang16_round() {
    local group="$1"
    local round="$2"
    local trace_on="$3"
    local symbol="$4"
    local offset="$5"

    local sync_dir="/tmp/sync_${group}_r${round}_$$"
    rm -rf "$sync_dir"
    mkdir -p "$sync_dir"

    local cname="vfp_${group}_r${round}"
    docker rm -f "$cname" >/dev/null 2>&1 || true

    local raw_csv="$RES_DIR/raw/${group}_round${round}.csv"
    local sum_json="$RES_DIR/raw/${group}_round${round}_bench.json"
    local bpf_json="$RES_DIR/raw/${group}_round${round}_bpf.json"

    docker run -d --name "$cname" \
        --network none \
        --cpuset-cpus "$CPU_ID" \
        --tmpfs /bench:rw \
        -v "$sync_dir:/sync" \
        "$BENCH_IMAGE" \
        --syscall openat \
        --path /bench/target \
        --warmup "$WARMUP" \
        --iters "$BENCH_ITERS" \
        --cpu "$CPU_ID" \
        --label "${group}_r${round}" \
        --ready-file /sync/bench.ready \
        --go-file /sync/go \
        --done-dir /sync/bench.done \
        --release-file /sync/release \
        --out-csv /sync/samples.csv \
        --summary-out /sync/bench.json >/dev/null

    wait_for_path "$sync_dir/bench.ready"

    local loader_pid=""
    if [ "$trace_on" = "1" ]; then
        local cpid
        cpid=$(docker inspect --format '{{.State.Pid}}' "$cname")
        "$LOADER_BIN" \
            --bpf "$BPF_OBJ" \
            --symbol "$symbol" \
            --offset "$offset" \
            --pid "${group}_r${round}:${cpid}" \
            --wait-opt-ms 600 \
            --ready-file "$sync_dir/loader.ready" \
            --stop-file "$sync_dir/loader.stop" \
            --out-json "$bpf_json" &
        loader_pid=$!
        wait_for_path "$sync_dir/loader.ready"
    fi

    touch "$sync_dir/go"
    wait_for_path "$sync_dir/bench.done" 12000

    if [ "$trace_on" = "1" ]; then
        touch "$sync_dir/loader.stop"
        wait "$loader_pid"
    fi

    touch "$sync_dir/release"
    local rc
    rc=$(docker wait "$cname")
    docker rm -f "$cname" >/dev/null 2>&1 || true

    cp "$sync_dir/samples.csv" "$raw_csv"
    cp "$sync_dir/bench.json" "$sum_json"
    rm -rf "$sync_dir"

    local total_calls ok_calls fail_calls p50 p95 mean bpf_hits status
    total_calls=$(jq -r '.total_calls' "$sum_json")
    ok_calls=$(jq -r '.ok_calls' "$sum_json")
    fail_calls=$(jq -r '.fail_calls' "$sum_json")
    p50=$(jq -r '.p50_ns' "$sum_json")
    p95=$(jq -r '.p95_ns' "$sum_json")
    mean=$(jq -r '.mean_ns' "$sum_json")
    bpf_hits=0
    if [ "$trace_on" = "1" ]; then
        bpf_hits=$(jq -r '.targets[0].bpf_hits' "$bpf_json")
    fi

    status="OK"
    if [ "$rc" != "0" ] || [ "$fail_calls" != "0" ]; then
        status="ANOMALY_SYSCALL_ERR"
    elif [ "$trace_on" = "1" ] && [ "$bpf_hits" != "$ok_calls" ]; then
        status="ANOMALY_COUNT_MISMATCH"
    fi

    local out_csv="$RES_DIR/clang16_rounds.csv"
    if [ ! -f "$out_csv" ]; then
        echo "kernel,group,round,trace_on,syscall,symbol,offset,cpu,warmup,total_calls,ok_calls,fail_calls,bpf_hits,mean_ns,p50_ns,p95_ns,status" > "$out_csv"
    fi
    echo "$KERNEL_TAG,$group,$round,$trace_on,openat,$symbol,$offset,$CPU_ID,$WARMUP,$total_calls,$ok_calls,$fail_calls,$bpf_hits,$mean,$p50,$p95,$status" >> "$out_csv"
    echo "[clang16-control] $group round $round ($status): p50=${p50}ns p95=${p95}ns ok=${ok_calls} bpf_hits=${bpf_hits}"
}

run_clang16_control() {
    start_docker_in_guest
    local pjson="$EV_DIR/probe_point_${KERNEL_TAG}.json"
    local symbol offset
    symbol=$(jq -r '.symbol' "$pjson")
    offset=$(jq -r '.offset_hex' "$pjson")
    local nrounds="${CLANG16_ROUNDS:-10}"

    echo "=== [Exp 1: clang-16 control] kernel=$KERNEL_TAG sym=$symbol+$offset rounds=$nrounds ==="
    for r in $(seq 1 "$nrounds"); do
        if [ $((r % 2)) -eq 1 ]; then
            run_one_clang16_round "C0" "$r" 0 "$symbol" "$offset"
            run_one_clang16_round "C1" "$r" 1 "$symbol" "$offset"
        else
            run_one_clang16_round "C1" "$r" 1 "$symbol" "$offset"
            run_one_clang16_round "C0" "$r" 0 "$symbol" "$offset"
        fi
    done
}

# ---------------------------------------------------------------------------
# 2. Multi-probe scaling (N = 0, 1, 3, 5 non-boostable callq probes)
# ---------------------------------------------------------------------------
run_one_multiprobe() {
    local nprobes="$1"
    local round="$2"
    shift 2
    local probe_specs=("$@")

    local sync_dir="/tmp/sync_mp_${KERNEL_TAG}_n${nprobes}_r${round}_$$"
    rm -rf "$sync_dir"
    mkdir -p "$sync_dir"

    local cname="vfp_mp_n${nprobes}_r${round}"
    docker rm -f "$cname" >/dev/null 2>&1 || true

    local sum_json="$RES_DIR/raw/mp_${KERNEL_TAG}_n${nprobes}_r${round}_bench.json"
    local bpf_json="$RES_DIR/raw/mp_${KERNEL_TAG}_n${nprobes}_r${round}_bpf.json"

    docker run -d --name "$cname" \
        --network none \
        --cpuset-cpus "$CPU_ID" \
        --tmpfs /bench:rw \
        -v "$sync_dir:/sync" \
        "$BENCH_IMAGE" \
        --syscall openat \
        --path /bench/target \
        --warmup "$WARMUP" \
        --iters "$BENCH_ITERS" \
        --cpu "$CPU_ID" \
        --label "mp_${KERNEL_TAG}_n${nprobes}_r${round}" \
        --ready-file /sync/bench.ready \
        --go-file /sync/go \
        --done-dir /sync/bench.done \
        --release-file /sync/release \
        --summary-out /sync/bench.json >/dev/null

    wait_for_path "$sync_dir/bench.ready"

    local loader_pid=""
    if [ "$nprobes" -gt 0 ]; then
        local cpid
        cpid=$(docker inspect --format '{{.State.Pid}}' "$cname")
        local loader_args=(
            --bpf "$BPF_OBJ"
            --pid "mp:${cpid}"
            --wait-opt-ms 700
            --ready-file "$sync_dir/loader.ready"
            --stop-file "$sync_dir/loader.stop"
            --out-json "$bpf_json"
        )
        for ((i = 0; i < nprobes; i++)); do
            loader_args+=(--probe "${probe_specs[$i]}")
        done
        "$LOADER_BIN" "${loader_args[@]}" &
        loader_pid=$!
        wait_for_path "$sync_dir/loader.ready"
    fi

    touch "$sync_dir/go"
    wait_for_path "$sync_dir/bench.done" 18000

    if [ "$nprobes" -gt 0 ]; then
        touch "$sync_dir/loader.stop"
        wait "$loader_pid"
    fi

    touch "$sync_dir/release"
    local rc
    rc=$(docker wait "$cname")
    docker rm -f "$cname" >/dev/null 2>&1 || true

    cp "$sync_dir/bench.json" "$sum_json"
    rm -rf "$sync_dir"

    local total_calls ok_calls fail_calls p50 p95 mean bpf_hits opt_cnt expected_hits status
    total_calls=$(jq -r '.total_calls' "$sum_json")
    ok_calls=$(jq -r '.ok_calls' "$sum_json")
    fail_calls=$(jq -r '.fail_calls' "$sum_json")
    p50=$(jq -r '.p50_ns' "$sum_json")
    p95=$(jq -r '.p95_ns' "$sum_json")
    mean=$(jq -r '.mean_ns' "$sum_json")
    bpf_hits=0
    opt_cnt=0
    if [ "$nprobes" -gt 0 ]; then
        bpf_hits=$(jq -r '.targets[0].bpf_hits' "$bpf_json")
        opt_cnt=$(jq -r '[.probes[].kprobe_list | select(contains("[OPTIMIZED]"))] | length' "$bpf_json")
    fi
    expected_hits=$((nprobes * ok_calls))

    status="OK"
    if [ "$rc" != "0" ] || [ "$fail_calls" != "0" ]; then
        status="ANOMALY_SYSCALL_ERR"
    elif [ "$nprobes" -gt 0 ] && [ "$bpf_hits" != "$expected_hits" ]; then
        status="ANOMALY_COUNT_MISMATCH"
    fi

    local out_csv="$RES_DIR/multiprobe_rounds.csv"
    if [ ! -f "$out_csv" ]; then
        echo "kernel,num_probes,round,total_calls,ok_calls,fail_calls,expected_hits,bpf_hits,opt_probes,mean_ns,p50_ns,p95_ns,status" > "$out_csv"
    fi
    echo "$KERNEL_TAG,$nprobes,$round,$total_calls,$ok_calls,$fail_calls,$expected_hits,$bpf_hits,$opt_cnt,$mean,$p50,$p95,$status" >> "$out_csv"
    echo "[multiprobe] $KERNEL_TAG N=$nprobes round=$round ($status): p50=${p50}ns p95=${p95}ns hits=${bpf_hits}/${expected_hits} opt=${opt_cnt}/${nprobes}"
}

run_multiprobe() {
    start_docker_in_guest
    local mjson="$EV_DIR/multiprobe_sites_${KERNEL_TAG}.json"
    local probe_str
    probe_str=$(jq -r '[.sites[].probe_spec] | join(" ")' "$mjson")
    read -r -a probe_specs <<< "$probe_str"
    echo "=== [Exp 2: Multi-probe eBPF] kernel=$KERNEL_TAG rounds=$ROUNDS probes=(${probe_specs[*]}) ==="

    for r in $(seq 1 "$ROUNDS"); do
        if [ $((r % 2)) -eq 1 ]; then
            for n in 0 1 3 5; do
                run_one_multiprobe "$n" "$r" "${probe_specs[@]}"
            done
        else
            for n in 5 3 1 0; do
                run_one_multiprobe "$n" "$r" "${probe_specs[@]}"
            done
        fi
    done
}

# ---------------------------------------------------------------------------
# 3. Multi-container concurrent throughput (C = 2, 4 containers; OFF vs ON)
# ---------------------------------------------------------------------------
run_one_throughput() {
    local ncont="$1"
    local round="$2"
    local trace_on="$3"
    local symbol="$4"
    local offset="$5"

    local sync_dir="/tmp/sync_tp_${KERNEL_TAG}_c${ncont}_t${trace_on}_r${round}_$$"
    rm -rf "$sync_dir"
    mkdir -p "$sync_dir"

    local cnames=()
    for i in $(seq 1 "$ncont"); do
        local cn="vfp_tp_${i}"
        docker rm -f "$cn" >/dev/null 2>&1 || true
        cnames+=("$cn")
        docker run -d --name "$cn" \
            --network none \
            --tmpfs /bench:rw \
            -v "$sync_dir:/sync" \
            "$BENCH_IMAGE" \
            --syscall openat \
            --path "/bench/target_${i}" \
            --warmup "$WARMUP" \
            --iters "$TP_ITERS" \
            --label "c${i}" \
            --ready-file "/sync/c${i}.ready" \
            --go-file /sync/go \
            --done-dir "/sync/c${i}.done" \
            --release-file /sync/release \
            --summary-out "/sync/c${i}_bench.json" >/dev/null
    done

    for i in $(seq 1 "$ncont"); do
        wait_for_path "$sync_dir/c${i}.ready"
    done

    local bpf_json="$RES_DIR/raw/tp_${KERNEL_TAG}_c${ncont}_t${trace_on}_r${round}_bpf.json"
    local loader_pid=""
    if [ "$trace_on" = "1" ]; then
        local loader_args=(
            --bpf "$BPF_OBJ"
            --symbol "$symbol"
            --offset "$offset"
            --wait-opt-ms 600
            --ready-file "$sync_dir/loader.ready"
            --stop-file "$sync_dir/loader.stop"
            --out-json "$bpf_json"
        )
        for i in $(seq 1 "$ncont"); do
            local cpid
            cpid=$(docker inspect --format '{{.State.Pid}}' "vfp_tp_${i}")
            loader_args+=(--pid "c${i}:${cpid}")
        done
        "$LOADER_BIN" "${loader_args[@]}" &
        loader_pid=$!
        wait_for_path "$sync_dir/loader.ready"
    fi

    local t0_ns t1_ns
    t0_ns=$(date +%s%N)
    touch "$sync_dir/go"

    for i in $(seq 1 "$ncont"); do
        wait_for_path "$sync_dir/c${i}.done" 24000
    done
    t1_ns=$(date +%s%N)

    if [ "$trace_on" = "1" ]; then
        touch "$sync_dir/loader.stop"
        wait "$loader_pid"
    fi

    touch "$sync_dir/release"
    local any_err=0
    for cn in "${cnames[@]}"; do
        local rc
        rc=$(docker wait "$cn")
        [ "$rc" != "0" ] && any_err=1
        docker rm -f "$cn" >/dev/null 2>&1 || true
    done

    local wall_ns=$((t1_ns - t0_ns))
    local total_ok=0 total_fail=0 total_hits=0 per_cont_match=1
    for i in $(seq 1 "$ncont"); do
        local ok fl
        ok=$(jq -r '.ok_calls' "$sync_dir/c${i}_bench.json")
        fl=$(jq -r '.fail_calls' "$sync_dir/c${i}_bench.json")
        total_ok=$((total_ok + ok))
        total_fail=$((total_fail + fl))
        if [ "$trace_on" = "1" ]; then
            local h
            h=$(jq -r --arg lbl "c${i}" '.targets[] | select(.label == $lbl) | .bpf_hits' "$bpf_json")
            total_hits=$((total_hits + h))
            if [ "$h" != "$ok" ]; then
                per_cont_match=0
            fi
        fi
    done

    local ops_per_sec
    ops_per_sec=$(python3 -c "print(f'{($total_ok / ($wall_ns / 1e9)):.2f}')")

    local status="OK"
    if [ "$any_err" != "0" ] || [ "$total_fail" != "0" ]; then
        status="ANOMALY_SYSCALL_ERR"
    elif [ "$trace_on" = "1" ] && [ "$per_cont_match" != "1" ]; then
        status="ANOMALY_COUNT_MISMATCH"
    fi

    rm -rf "$sync_dir"

    local out_csv="$RES_DIR/throughput_rounds.csv"
    if [ ! -f "$out_csv" ]; then
        echo "kernel,containers,trace_on,round,total_ok_calls,total_fail_calls,total_bpf_hits,wall_ns,throughput_ops_sec,status" > "$out_csv"
    fi
    echo "$KERNEL_TAG,$ncont,$trace_on,$round,$total_ok,$total_fail,$total_hits,$wall_ns,$ops_per_sec,$status" >> "$out_csv"
    echo "[throughput] $KERNEL_TAG C=$ncont trace=$trace_on round=$round ($status): ${ops_per_sec} ops/s ok=${total_ok} hits=${total_hits}"
}

run_throughput() {
    start_docker_in_guest
    local pjson="$EV_DIR/probe_point_${KERNEL_TAG}.json"
    local symbol offset
    symbol=$(jq -r '.symbol' "$pjson")
    offset=$(jq -r '.offset_hex' "$pjson")

    echo "=== [Exp 3: Multi-container throughput] kernel=$KERNEL_TAG sym=$symbol+$offset rounds=$TP_ROUNDS ==="
    for ncont in 2 4; do
        for r in $(seq 1 "$TP_ROUNDS"); do
            if [ $((r % 2)) -eq 1 ]; then
                run_one_throughput "$ncont" "$r" 0 "$symbol" "$offset"
                run_one_throughput "$ncont" "$r" 1 "$symbol" "$offset"
            else
                run_one_throughput "$ncont" "$r" 1 "$symbol" "$offset"
                run_one_throughput "$ncont" "$r" 0 "$symbol" "$offset"
            fi
        done
    done
}

# ---------------------------------------------------------------------------
# 4. Mini-LEBench unprobed static overhead across 7 syscalls
# ---------------------------------------------------------------------------
run_mini_lebench() {
    start_docker_in_guest
    local syscalls=(getpid eventfd2 statx openat read write mmap_munmap)
    local out_csv="$RES_DIR/mini_lebench_static.csv"
    if [ ! -f "$out_csv" ]; then
        echo "kernel,syscall,round,iters,ok_calls,fail_calls,mean_ns,p50_ns,p95_ns,status" > "$out_csv"
    fi

    echo "=== [Exp 4: Mini-LEBench unprobed static cost] kernel=$KERNEL_TAG rounds=$MINI_ROUNDS iters=$MINI_ITERS ==="
    for r in $(seq 1 "$MINI_ROUNDS"); do
        for sc in "${syscalls[@]}"; do
            local sync_dir="/tmp/sync_mini_${sc}_r${r}_$$"
            rm -rf "$sync_dir"
            mkdir -p "$sync_dir"
            local cname="vfp_mini_${sc}_r${r}"
            docker rm -f "$cname" >/dev/null 2>&1 || true

            docker run --rm --name "$cname" \
                --network none \
                --cpuset-cpus "$CPU_ID" \
                --tmpfs /bench:rw \
                -v "$sync_dir:/sync" \
                "$BENCH_IMAGE" \
                --syscall "$sc" \
                --path /bench/target \
                --warmup "$WARMUP" \
                --iters "$MINI_ITERS" \
                --cpu "$CPU_ID" \
                --label "mini_${KERNEL_TAG}_${sc}_r${r}" \
                --summary-out /sync/bench.json >/dev/null

            local ok fl mean p50 p95 status
            ok=$(jq -r '.ok_calls' "$sync_dir/bench.json")
            fl=$(jq -r '.fail_calls' "$sync_dir/bench.json")
            mean=$(jq -r '.mean_ns' "$sync_dir/bench.json")
            p50=$(jq -r '.p50_ns' "$sync_dir/bench.json")
            p95=$(jq -r '.p95_ns' "$sync_dir/bench.json")
            status="OK"
            [ "$fl" != "0" ] && status="ANOMALY"
            rm -rf "$sync_dir"

            echo "$KERNEL_TAG,$sc,$r,$MINI_ITERS,$ok,$fl,$mean,$p50,$p95,$status" >> "$out_csv"
            echo "[mini-lebench] $KERNEL_TAG $sc round=$r ($status): p50=${p50}ns p95=${p95}ns"
        done
    done
}

case "$MODE" in
    clang16-control) run_clang16_control ;;
    multiprobe)      run_multiprobe ;;
    throughput)      run_throughput ;;
    mini-lebench)    run_mini_lebench ;;
    *)
        echo "Unknown mode: $MODE" >&2
        exit 2
        ;;
esac
