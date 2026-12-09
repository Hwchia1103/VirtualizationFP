#!/usr/bin/env bash
set -euo pipefail

# Runs INSIDE the QEMU guest for Items 3 & 4:
#   - Item 3A (sec-demo) : 20-rule Mini-Tetragon intrusion detection + cgroup/connect4 active blocking
#   - Item 3B (sec-scale): Multi-rule security scaling (0, 6, 12, 20 rules) on read & openat
#   - Item 4  (pmu-diag) : Hardware vPMU (bpf_perf_event_read_value) diagnosis of Uno's static cost

EXP_MODE="${1:?Usage: $0 <smoke|sec-demo|sec-scale|pmu-diag|all>}"
KERNEL_TAG="${KERNEL_TAG:-baseline-clang16}"
CPU_ID="${CPU_ID:-1}"
WARMUP="${WARMUP:-1000}"
ITERS="${ITERS:-30000}"
ROUNDS="${ROUNDS:-5}"
PMU_ROUNDS="${PMU_ROUNDS:-3}"
PMU_ITERS="${PMU_ITERS:-20000}"

WORK_DIR="/work"
RES_DIR="$WORK_DIR/results"
EV_DIR="$RES_DIR/evidence"
RAW_DIR="$RES_DIR/raw"
BENCH_IMAGE="virtualfp-bench:latest"

mkdir -p "$RAW_DIR" "$EV_DIR"

cp "$WORK_DIR/src/runtime_security/sec_loader" /tmp/sec_loader
cp "$WORK_DIR/src/runtime_security/runtime_sec.bpf.o" /tmp/runtime_sec.bpf.o
cp "$WORK_DIR/src/runtime_security/sec_attacker" /tmp/sec_attacker
cp "$WORK_DIR/src/pmu_diagnosis/pmu_loader" /tmp/pmu_loader
cp "$WORK_DIR/src/pmu_diagnosis/pmu_diag.bpf.o" /tmp/pmu_diag.bpf.o
chmod +x /tmp/sec_loader /tmp/sec_attacker /tmp/pmu_loader

SITES_JSON="$EV_DIR/security_sites_${KERNEL_TAG}.json"

start_docker_in_guest() {
    if docker info >/dev/null 2>&1; then return 0; fi
    echo "[guest] Starting containerd and dockerd..."
    mkdir -p /var/lib/docker /run/containerd /var/log
    containerd >/var/log/containerd.log 2>&1 &
    for _ in $(seq 1 50); do [ -S /run/containerd/containerd.sock ] && break; sleep 0.2; done
    dockerd \
        --containerd=/run/containerd/containerd.sock \
        --storage-driver=overlay2 \
        --exec-opt native.cgroupdriver=cgroupfs \
        --iptables=false --ip-masq=false --bridge=none \
        >/var/log/dockerd.log 2>&1 &
    for _ in $(seq 1 100); do docker info >/dev/null 2>&1 && break; sleep 0.2; done
    if ! docker image inspect "$BENCH_IMAGE" >/dev/null 2>&1; then
        docker load -i "$WORK_DIR/guest/virtualfp-bench.tar"
    fi
}

wait_for_path() {
    local p="$1"
    local max_iters="${2:-6000}"
    for _ in $(seq 1 "$max_iters"); do [ -e "$p" ] && return 0; sleep 0.01; done
    echo "ERROR: timed out waiting for $p" >&2
    return 1
}

# Build --rule args array for first N rules from security_sites_<kernel>.json
build_rule_args() {
    local n="$1"
    RULE_ARGS=()
    if [ "$n" -le 0 ]; then return 0; fi
    local i=0
    while [ "$i" -lt "$n" ]; do
        local kind dom spec rkind
        kind=$(jq -r --argjson i "$i" '.rules[$i].kind' "$SITES_JSON")
        dom=$(jq -r --argjson i "$i" '.rules[$i].domain' "$SITES_JSON")
        spec=$(jq -r --argjson i "$i" '.rules[$i].probe_spec' "$SITES_JSON")
        rkind="silent"
        if [ "$kind" = "open_inspect" ]; then
            rkind="open_inspect"
        elif [ "$kind" = "audit_alert" ]; then
            case "$dom" in
                EXECVE)    rkind="exec" ;;
                PRIVILEGE) rkind="priv" ;;
                ESCAPE)    rkind="escape" ;;
                *)         rkind="silent" ;;
            esac
        fi
        RULE_ARGS+=(--rule "${rkind}:${spec}")
        i=$((i + 1))
    done
}

run_pinned() {
    if command -v taskset >/dev/null 2>&1; then
        taskset -c 0 "$@" &
    else
        "$@" &
    fi
}

# ---------------------------------------------------------------------------
# Item 3A: Live 20-Rule Mini-Tetragon + cgroup/connect4 Active Blocking Demo
# ---------------------------------------------------------------------------
run_sec_demo() {
    echo "=== [sec-demo] Kernel=$KERNEL_TAG (20 mid-function rules + cgroup/connect4 block port 9999) ==="
    local sdir="/tmp/sync_secdemo_$$"
    rm -rf "$sdir"; mkdir -p "$sdir"
    docker rm -f vfp_sec_benign vfp_sec_attack >/dev/null 2>&1 || true

    docker run -d --name vfp_sec_benign --network none --tmpfs /bench:rw \
        -v /tmp/sec_attacker:/bin/sec_attacker:ro -v "$sdir:/sync" \
        --entrypoint /bin/sec_attacker "$BENCH_IMAGE" \
        --mode benign --ready-file /sync/b.ready --go-file /sync/go \
        --done-dir /sync/b.done --release-file /sync/release --out-json /sync/b_out.json >/dev/null

    docker run -d --name vfp_sec_attack --network none --security-opt seccomp=unconfined --tmpfs /bench:rw \
        -v /tmp/sec_attacker:/bin/sec_attacker:ro -v "$sdir:/sync" \
        --entrypoint /bin/sec_attacker "$BENCH_IMAGE" \
        --mode attack --ready-file /sync/a.ready --go-file /sync/go \
        --done-dir /sync/a.done --release-file /sync/release --out-json /sync/a_out.json >/dev/null

    wait_for_path "$sdir/b.ready"
    wait_for_path "$sdir/a.ready"
    local pid_b pid_a
    pid_b=$(docker inspect --format '{{.State.Pid}}' vfp_sec_benign)
    pid_a=$(docker inspect --format '{{.State.Pid}}' vfp_sec_attack)

    build_rule_args 20
    local out_json="$EV_DIR/sec_demo_${KERNEL_TAG}.json"
    run_pinned /tmp/sec_loader \
        --bpf /tmp/runtime_sec.bpf.o \
        "${RULE_ARGS[@]}" \
        --cgroup-net \
        --pid "benign:${pid_b}:0" \
        --pid "attacker:${pid_a}:9999" \
        --wait-opt-ms 600 \
        --ready-file "$sdir/bpf.ready" \
        --stop-file "$sdir/bpf.stop" \
        --out-json "$out_json"
    local lpid=$!

    wait_for_path "$sdir/bpf.ready"
    touch "$sdir/go"
    wait_for_path "$sdir/b.done"
    wait_for_path "$sdir/a.done"

    touch "$sdir/bpf.stop"
    wait "$lpid"
    touch "$sdir/release"
    docker wait vfp_sec_benign vfp_sec_attack >/dev/null

    cp "$sdir/b_out.json" "$EV_DIR/sec_demo_benign_${KERNEL_TAG}.json"
    cp "$sdir/a_out.json" "$EV_DIR/sec_demo_attacker_${KERNEL_TAG}.json"
    docker rm -f vfp_sec_benign vfp_sec_attack >/dev/null 2>&1 || true
    rm -rf "$sdir"

    echo "  Benign container:   $(jq -c '.' "$EV_DIR/sec_demo_benign_${KERNEL_TAG}.json")"
    echo "  Attacker container: $(jq -c '.' "$EV_DIR/sec_demo_attacker_${KERNEL_TAG}.json")"
    echo "  BPF sec targets:    $(jq -c '.targets' "$out_json")"
    echo "  Sample alerts (5):  $(jq -c '.sample_alerts[:5]' "$out_json")"
}

# ---------------------------------------------------------------------------
# Item 3B: Mini-Tetragon Multi-Rule Scaling (0, 6, 12, 20 rules)
# ---------------------------------------------------------------------------
run_sec_scale() {
    local out_csv="$RES_DIR/runtime_sec_scaling.csv"
    if [ ! -f "$out_csv" ]; then
        echo "kernel,syscall,num_rules,opt_rules,round,iters,ok_calls,rule_hits,alerts,p50_ns,p95_ns,mean_ns,status" > "$out_csv"
    fi

    for r in $(seq 1 "$ROUNDS"); do
        for sc in openat read; do
            for n in 0 6 12 20; do
                local sdir="/tmp/sync_ss_${sc}_n${n}_r${r}_$$"
                rm -rf "$sdir"; mkdir -p "$sdir"
                local cname="vfp_ss_${sc}_n${n}_r${r}"
                docker rm -f "$cname" >/dev/null 2>&1 || true

                docker run -d --name "$cname" --network none \
                    --cpuset-cpus "$CPU_ID" --tmpfs /bench:rw -v "$sdir:/sync" \
                    "$BENCH_IMAGE" \
                    --syscall "$sc" --path /bench/app_data --warmup "$WARMUP" --iters "$ITERS" \
                    --cpu "$CPU_ID" --label "ss_${sc}_n${n}_r${r}" \
                    --ready-file /sync/w.ready --go-file /sync/go \
                    --done-dir /sync/w.done --release-file /sync/release \
                    --summary-out /sync/w_sum.json >/dev/null

                wait_for_path "$sdir/w.ready"
                local pid
                pid=$(docker inspect --format '{{.State.Pid}}' "$cname")

                local lpid=""
                local bpf_json="$RAW_DIR/ss_${KERNEL_TAG}_${sc}_n${n}_r${r}_bpf.json"
                if [ "$n" -gt 0 ]; then
                    build_rule_args "$n"
                    run_pinned /tmp/sec_loader \
                        --bpf /tmp/runtime_sec.bpf.o \
                        "${RULE_ARGS[@]}" \
                        --pid "worker:${pid}:0" \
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
                local sum_json="$RAW_DIR/ss_${KERNEL_TAG}_${sc}_n${n}_r${r}_bench.json"
                cp "$sdir/w_sum.json" "$sum_json"
                docker rm -f "$cname" >/dev/null 2>&1 || true
                rm -rf "$sdir"

                local ok fail p50 p95 mean opt=0 hits=0 alerts=0 st="OK"
                ok=$(jq -r '.ok_calls' "$sum_json")
                fail=$(jq -r '.fail_calls' "$sum_json")
                p50=$(jq -r '.p50_ns' "$sum_json")
                p95=$(jq -r '.p95_ns' "$sum_json")
                mean=$(jq -r '.mean_ns' "$sum_json")
                if [ "$n" -gt 0 ]; then
                    opt=$(jq -r '.opt_rules' "$bpf_json")
                    hits=$(jq -r '.targets[0].total_rule_hits' "$bpf_json")
                    alerts=$(jq -r '.alerts_emitted' "$bpf_json")
                fi
                [ "$fail" != "0" ] || [ "$ok" != "$ITERS" ] && st="FAIL_SYSCALL"
                [ "$alerts" != "0" ] && st="UNEXPECTED_ALERT($alerts)"

                echo "$KERNEL_TAG,$sc,$n,$opt,$r,$ITERS,$ok,$hits,$alerts,$p50,$p95,$mean,$st" >> "$out_csv"
                echo "[sec-scale] $KERNEL_TAG $sc rules=$n opt=$opt/$n r=$r ($st): p50=${p50}ns hits=$hits alerts=$alerts"
            done
        done
    done
}

# ---------------------------------------------------------------------------
# Item 4: Hardware vPMU Static Overhead Diagnosis (5 unprobed syscalls)
# ---------------------------------------------------------------------------
run_pmu_diag() {
    local out_csv="$RES_DIR/pmu_static_diagnosis.csv"
    if [ ! -f "$out_csv" ]; then
        echo "kernel,syscall,round,iters,calls,enabled_mask,user_p50_ns,avg_kernel_ns,cycles,insns,ipc,branches,br_misses,l1i_misses,itlb_misses,status" > "$out_csv"
    fi

    # syscall:nr1:nr2
    local specs=(
        "getpid:39:-1"
        "read:17:-1"
        "statx:332:-1"
        "openat:257:-1"
        "mmap_munmap:9:11"
    )

    for r in $(seq 1 "$PMU_ROUNDS"); do
        for sp in "${specs[@]}"; do
            local IFS=':'
            read -r sc nr1 nr2 <<< "$sp"
            IFS=$' \t\n'

            local sdir="/tmp/sync_pmu_${sc}_r${r}_$$"
            rm -rf "$sdir"; mkdir -p "$sdir"
            local cname="vfp_pmu_${sc}_r${r}"
            docker rm -f "$cname" >/dev/null 2>&1 || true

            docker run -d --name "$cname" --network none \
                --cpuset-cpus "$CPU_ID" --tmpfs /bench:rw -v "$sdir:/sync" \
                "$BENCH_IMAGE" \
                --syscall "$sc" --path /bench/pmu_target --warmup "$WARMUP" --iters "$PMU_ITERS" \
                --cpu "$CPU_ID" --label "pmu_${sc}_r${r}" \
                --ready-file /sync/w.ready --go-file /sync/go \
                --done-dir /sync/w.done --release-file /sync/release \
                --summary-out /sync/w_sum.json >/dev/null

            wait_for_path "$sdir/w.ready"
            local pid
            pid=$(docker inspect --format '{{.State.Pid}}' "$cname")

            local pmu_json="$RAW_DIR/pmu_${KERNEL_TAG}_${sc}_r${r}.json"
            run_pinned /tmp/pmu_loader \
                --bpf /tmp/pmu_diag.bpf.o \
                --pid "$pid" --nr1 "$nr1" --nr2 "$nr2" --cpu "$CPU_ID" \
                --ready-file "$sdir/pmu.ready" --stop-file "$sdir/pmu.stop" \
                --out-json "$pmu_json"
            local lpid=$!
            wait_for_path "$sdir/pmu.ready"

            touch "$sdir/go"
            wait_for_path "$sdir/w.done"
            touch "$sdir/pmu.stop"
            wait "$lpid"
            touch "$sdir/release"
            docker wait "$cname" >/dev/null

            local sum_json="$RAW_DIR/pmu_${KERNEL_TAG}_${sc}_r${r}_bench.json"
            cp "$sdir/w_sum.json" "$sum_json"
            docker rm -f "$cname" >/dev/null 2>&1 || true
            rm -rf "$sdir"

            local up50 calls mask kns cyc ins ipc br brm l1i itlb st="OK"
            up50=$(jq -r '.p50_ns' "$sum_json")
            calls=$(jq -r '.calls' "$pmu_json")
            mask=$(jq -r '.enabled_mask' "$pmu_json")
            kns=$(jq -r '.avg_kernel_ns' "$pmu_json")
            cyc=$(jq -r '.per_call.cycles' "$pmu_json")
            ins=$(jq -r '.per_call.insns' "$pmu_json")
            ipc=$(jq -r '.ipc' "$pmu_json")
            br=$(jq -r '.per_call.branches' "$pmu_json")
            brm=$(jq -r '.per_call.br_misses' "$pmu_json")
            l1i=$(jq -r '.per_call.l1i_misses' "$pmu_json")
            itlb=$(jq -r '.per_call.itlb_misses' "$pmu_json")
            [ "$calls" -lt "$PMU_ITERS" ] && st="FAIL_CALLS($calls)"

            echo "$KERNEL_TAG,$sc,$r,$PMU_ITERS,$calls,$mask,$up50,$kns,$cyc,$ins,$ipc,$br,$brm,$l1i,$itlb,$st" >> "$out_csv"
            echo "[pmu-diag] $KERNEL_TAG $sc r=$r ($st) mask=$mask: cyc=$cyc insns=$ins ipc=$ipc l1i=$l1i itlb=$itlb br_m=$brm"
        done
    done
}

start_docker_in_guest

case "$EXP_MODE" in
    smoke)
        run_sec_demo
        PMU_ROUNDS=1 PMU_ITERS=5000 run_pmu_diag
        ;;
    sec-demo)
        run_sec_demo
        ;;
    sec-scale)
        run_sec_scale
        ;;
    pmu-diag)
        run_pmu_diag
        ;;
    all)
        run_sec_demo
        run_sec_scale
        run_pmu_diag
        ;;
    *)
        echo "Unknown mode: $EXP_MODE" >&2
        exit 2
        ;;
esac
