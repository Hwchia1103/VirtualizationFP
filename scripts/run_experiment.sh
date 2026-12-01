#!/usr/bin/env bash
set -euo pipefail

# Runs INSIDE the QEMU guest to execute:
#   1. verify-plain       : Stage 2 single-process kprobe accuracy & optional GDB hold
#   2. verify-containers  : Stage 3 Container A (10,000) & B (50,000) accuracy check
#   3. benchmark          : Stage 4 interleaved 10-round OFF/ON latency measurement
#
# All results are written to /work/results (mounted via virtio-9p from host).

MODE="${1:?Usage: $0 <verify-plain|verify-containers|benchmark>}"
KERNEL_TAG="${KERNEL_TAG:-baseline}"   # baseline or uno
SYMBOL="${SYMBOL:-do_filp_open}"
OFFSET="${OFFSET:-0x0}"
SYSCALL_NAME="${SYSCALL_NAME:-openat}"
CPU_ID="${CPU_ID:-1}"
WARMUP="${WARMUP:-2000}"
BENCH_ITERS="${BENCH_ITERS:-50000}"
ROUNDS="${ROUNDS:-10}"
HOLD_FOR_GDB_SEC="${HOLD_FOR_GDB_SEC:-0}"

WORK_DIR="/work"
RES_DIR="$WORK_DIR/results"
BIN_DIR="/opt/virtualfp"
BENCH_BIN="$BIN_DIR/syscall_bench"
LOADER_BIN="$BIN_DIR/trace_loader"
BPF_OBJ="$BIN_DIR/syscall_trace.bpf.o"
BENCH_IMAGE="virtualfp-bench:latest"

mkdir -p "$RES_DIR/raw" "$RES_DIR/evidence"

start_docker_in_guest() {
    if docker info >/dev/null 2>&1; then
        return 0
    fi

    echo "[guest] Starting containerd and dockerd (cgroupfs on cgroup v2, overlay2 on ext4)..."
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
    local max_iters="${2:-3000}" # 3000 * 10ms = 30s
    for _ in $(seq 1 "$max_iters"); do
        if [ -e "$p" ]; then
            return 0
        fi
        sleep 0.01
    done
    echo "ERROR: timed out waiting for $p" >&2
    return 1
}

run_verify_plain() {
    local iters="${PLAIN_ITERS:-5000}"
    local sync_dir="/tmp/sync_plain_$$"
    rm -rf "$sync_dir"
    mkdir -p "$sync_dir"

    echo "=== [Stage 2] Plain process verification: kernel=$KERNEL_TAG sym=$SYMBOL+$OFFSET iters=$iters ==="

    # Run plain process in its own dedicated cgroup v2 so no other host processes share its cgroup ID
    local cg_dir="/sys/fs/cgroup/virtualfp_plain_$$"
    mkdir -p "$cg_dir"

    (
        echo $$ > "$cg_dir/cgroup.procs"
        exec "$BENCH_BIN" \
            --syscall "$SYSCALL_NAME" \
            --path "/tmp/plain_target" \
            --warmup "$WARMUP" \
            --iters "$iters" \
            --cpu "$CPU_ID" \
            --label "plain_${KERNEL_TAG}" \
            --ready-file "$sync_dir/bench.ready" \
            --go-file "$sync_dir/go" \
            --done-dir "$sync_dir/bench.done" \
            --release-file "$sync_dir/release" \
            --summary-out "$RES_DIR/evidence/plain_${KERNEL_TAG}_bench.json"
    ) &
    local bench_pid=$!

    wait_for_path "$sync_dir/bench.ready"

    "$LOADER_BIN" \
        --bpf "$BPF_OBJ" \
        --symbol "$SYMBOL" \
        --offset "$OFFSET" \
        --pid "plain:${bench_pid}" \
        --wait-opt-ms 600 \
        --ready-file "$sync_dir/loader.ready" \
        --stop-file "$sync_dir/loader.stop" \
        --out-json "$RES_DIR/evidence/plain_${KERNEL_TAG}_bpf.json" &
    local loader_pid=$!

    wait_for_path "$sync_dir/loader.ready"

    # Capture runtime /sys/kernel/debug/kprobes/list while attached & optimized
    cat /sys/kernel/debug/kprobes/list > "$RES_DIR/evidence/kprobes_list_${KERNEL_TAG}.txt" || true

    # Optional hold so host-side GDB can inspect live patched bytes in kernel text
    if [ "$HOLD_FOR_GDB_SEC" -gt 0 ]; then
        echo "PROBE_READY_FOR_GDB kernel=$KERNEL_TAG symbol=$SYMBOL offset=$OFFSET"
        sleep "$HOLD_FOR_GDB_SEC"
    fi

    touch "$sync_dir/go"
    wait_for_path "$sync_dir/bench.done"

    # Snapshot BPF counters and detach BEFORE bench exits
    touch "$sync_dir/loader.stop"
    wait "$loader_pid"

    touch "$sync_dir/release"
    wait "$bench_pid"

    rmdir "$cg_dir" 2>/dev/null || true
    rm -rf "$sync_dir"

    echo "[Stage 2] Plain verification complete. Bench JSON:"
    cat "$RES_DIR/evidence/plain_${KERNEL_TAG}_bench.json"
    echo "[Stage 2] BPF JSON:"
    cat "$RES_DIR/evidence/plain_${KERNEL_TAG}_bpf.json"
}

run_verify_containers() {
    start_docker_in_guest

    local iters_a="${ITERS_A:-10000}"
    local iters_b="${ITERS_B:-50000}"
    local sync_dir="/tmp/sync_ab_$$"
    rm -rf "$sync_dir"
    mkdir -p "$sync_dir"

    echo "=== [Stage 3] Container A ($iters_a) & B ($iters_b) verification: kernel=$KERNEL_TAG sym=$SYMBOL+$OFFSET ==="

    docker rm -f vfp_a vfp_b >/dev/null 2>&1 || true

    docker run -d --name vfp_a \
        --network none \
        --tmpfs /bench:rw \
        -v "$sync_dir:/sync" \
        "$BENCH_IMAGE" \
        --syscall "$SYSCALL_NAME" \
        --path /bench/target_a \
        --warmup "$WARMUP" \
        --iters "$iters_a" \
        --label A \
        --ready-file /sync/a.ready \
        --go-file /sync/go \
        --done-dir /sync/a.done \
        --release-file /sync/release \
        --summary-out /sync/a_bench.json >/dev/null

    docker run -d --name vfp_b \
        --network none \
        --tmpfs /bench:rw \
        -v "$sync_dir:/sync" \
        "$BENCH_IMAGE" \
        --syscall "$SYSCALL_NAME" \
        --path /bench/target_b \
        --warmup "$WARMUP" \
        --iters "$iters_b" \
        --label B \
        --ready-file /sync/b.ready \
        --go-file /sync/go \
        --done-dir /sync/b.done \
        --release-file /sync/release \
        --summary-out /sync/b_bench.json >/dev/null

    wait_for_path "$sync_dir/a.ready"
    wait_for_path "$sync_dir/b.ready"

    local pid_a pid_b
    pid_a=$(docker inspect --format '{{.State.Pid}}' vfp_a)
    pid_b=$(docker inspect --format '{{.State.Pid}}' vfp_b)
    echo "[Stage 3] Container PIDs: A=$pid_a, B=$pid_b"

    "$LOADER_BIN" \
        --bpf "$BPF_OBJ" \
        --symbol "$SYMBOL" \
        --offset "$OFFSET" \
        --pid "A:${pid_a}" \
        --pid "B:${pid_b}" \
        --wait-opt-ms 600 \
        --ready-file "$sync_dir/loader.ready" \
        --stop-file "$sync_dir/loader.stop" \
        --out-json "$RES_DIR/evidence/containers_${KERNEL_TAG}_bpf.json" &
    local loader_pid=$!

    wait_for_path "$sync_dir/loader.ready"

    # Release both containers simultaneously after probe is attached, optimized, and zeroed
    touch "$sync_dir/go"
    wait_for_path "$sync_dir/a.done" 6000
    wait_for_path "$sync_dir/b.done" 6000

    # Stop loader & snapshot BEFORE releasing containers to exit
    touch "$sync_dir/loader.stop"
    wait "$loader_pid"

    touch "$sync_dir/release"
    docker wait vfp_a vfp_b >/dev/null

    cp "$sync_dir/a_bench.json" "$RES_DIR/evidence/containers_${KERNEL_TAG}_A_bench.json"
    cp "$sync_dir/b_bench.json" "$RES_DIR/evidence/containers_${KERNEL_TAG}_B_bench.json"

    docker rm -f vfp_a vfp_b >/dev/null 2>&1 || true
    rm -rf "$sync_dir"

    echo "[Stage 3] Container A bench:"
    cat "$RES_DIR/evidence/containers_${KERNEL_TAG}_A_bench.json"
    echo "[Stage 3] Container B bench:"
    cat "$RES_DIR/evidence/containers_${KERNEL_TAG}_B_bench.json"
    echo "[Stage 3] BPF counts:"
    cat "$RES_DIR/evidence/containers_${KERNEL_TAG}_bpf.json"
}

run_one_bench_round() {
    local group="$1"   # A0, A1, B0, B1
    local round="$2"   # 1..ROUNDS
    local trace_on="$3" # 0 or 1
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
        --syscall "$SYSCALL_NAME" \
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
            --symbol "$SYMBOL" \
            --offset "$OFFSET" \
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

    local rounds_csv="$RES_DIR/latency_rounds.csv"
    if [ ! -f "$rounds_csv" ]; then
        echo "kernel,group,round,trace_on,syscall,symbol,offset,cpu,warmup,total_calls,ok_calls,fail_calls,bpf_hits,mean_ns,p50_ns,p95_ns,status" > "$rounds_csv"
    fi
    echo "$KERNEL_TAG,$group,$round,$trace_on,$SYSCALL_NAME,$SYMBOL,$OFFSET,$CPU_ID,$WARMUP,$total_calls,$ok_calls,$fail_calls,$bpf_hits,$mean,$p50,$p95,$status" >> "$rounds_csv"
    echo "[Stage 4] $group round $round ($status): p50=${p50}ns p95=${p95}ns mean=${mean}ns ok=${ok_calls} bpf_hits=${bpf_hits}"
}

run_benchmark() {
    start_docker_in_guest

    local grp_off grp_on
    if [ "$KERNEL_TAG" = "baseline" ]; then
        grp_off="A0"
        grp_on="A1"
    else
        grp_off="B0"
        grp_on="B1"
    fi

    echo "=== [Stage 4] Formal latency benchmark: kernel=$KERNEL_TAG ($grp_off/$grp_on), rounds=$ROUNDS, iters=$BENCH_ITERS, cpu=$CPU_ID ==="
    for r in $(seq 1 "$ROUNDS"); do
        # Interleave OFF/ON order between odd and even rounds
        if [ $((r % 2)) -eq 1 ]; then
            run_one_bench_round "$grp_off" "$r" 0
            run_one_bench_round "$grp_on" "$r" 1
        else
            run_one_bench_round "$grp_on" "$r" 1
            run_one_bench_round "$grp_off" "$r" 0
        fi
    done
}

case "$MODE" in
    verify-plain)
        run_verify_plain
        ;;
    verify-containers)
        run_verify_containers
        ;;
    benchmark)
        run_benchmark
        ;;
    *)
        echo "Unknown mode: $MODE" >&2
        exit 2
        ;;
esac
