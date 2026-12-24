#!/usr/bin/env bash
set -euo pipefail

# Isolated Demo Guest Runner for VirtualFP 5-Minute Live Video Demo.
# Reads static site metadata read-only from /work/results/evidence/,
# and writes ALL demo outputs exclusively to /work/build/demo_out/
# so /work/results/ is NEVER modified.

DEMO_PART="${1:?Usage: $0 <part2|part2-opt|part3|part4|part5>}"
KERNEL_TAG="${KERNEL_TAG:-uno}"
CPU_ID="${CPU_ID:-1}"

WORK_DIR="/work"
EV_RO_DIR="$WORK_DIR/results/evidence"
OUT_ROOT="$WORK_DIR/build/demo_out"
BENCH_IMAGE="virtualfp-bench:latest"

mkdir -p "$OUT_ROOT"

start_docker_in_guest() {
    if docker info >/dev/null 2>&1; then
        return 0
    fi
    echo "[demo-guest] Starting containerd and dockerd..."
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
        --iptables=false --ip-masq=false --bridge=none \
        >/var/log/dockerd.log 2>&1 &
    for _ in $(seq 1 100); do
        docker info >/dev/null 2>&1 && break
        sleep 0.2
    done
    if ! docker info >/dev/null 2>&1; then
        echo "ERROR: dockerd failed to start inside guest" >&2
        tail -n 40 /var/log/dockerd.log >&2 || true
        exit 1
    fi
    if ! docker image inspect "$BENCH_IMAGE" >/dev/null 2>&1; then
        docker load -i "$WORK_DIR/guest/virtualfp-bench.tar" >/dev/null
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

run_pinned_cpu0() {
    if command -v taskset >/dev/null 2>&1; then
        taskset -c 0 "$@" &
    else
        "$@" &
    fi
}

# =========================================================================
# Part 2: Container A (10,000) & B (50,000) cgroup v2 Precision Tracking
# =========================================================================
run_part2() {
    local out_dir="$OUT_ROOT/part2"
    rm -rf "$out_dir"; mkdir -p "$out_dir"
    start_docker_in_guest

    local symbol="do_filp_open"
    local offset="0xb0"
    [ "$KERNEL_TAG" = "baseline" ] && offset="0x9a"

    local sdir="/tmp/sync_demo_p2_$$"
    rm -rf "$sdir"; mkdir -p "$sdir"
    docker rm -f vfp_demo_a vfp_demo_b >/dev/null 2>&1 || true

    docker run -d --name vfp_demo_a --network none --tmpfs /bench:rw -v "$sdir:/sync" \
        "$BENCH_IMAGE" --syscall openat --path /bench/target_a \
        --warmup 2000 --iters 10000 --label A \
        --ready-file /sync/a.ready --go-file /sync/go \
        --done-dir /sync/a.done --release-file /sync/release \
        --summary-out /sync/a_bench.json >/dev/null

    docker run -d --name vfp_demo_b --network none --tmpfs /bench:rw -v "$sdir:/sync" \
        "$BENCH_IMAGE" --syscall openat --path /bench/target_b \
        --warmup 2000 --iters 50000 --label B \
        --ready-file /sync/b.ready --go-file /sync/go \
        --done-dir /sync/b.done --release-file /sync/release \
        --summary-out /sync/b_bench.json >/dev/null

    wait_for_path "$sdir/a.ready"
    wait_for_path "$sdir/b.ready"
    local pid_a pid_b
    pid_a=$(docker inspect --format '{{.State.Pid}}' vfp_demo_a)
    pid_b=$(docker inspect --format '{{.State.Pid}}' vfp_demo_b)

    /opt/virtualfp/trace_loader \
        --bpf /opt/virtualfp/syscall_trace.bpf.o \
        --symbol "$symbol" --offset "$offset" \
        --pid "A:${pid_a}" --pid "B:${pid_b}" \
        --wait-opt-ms 600 \
        --ready-file "$sdir/loader.ready" \
        --stop-file "$sdir/loader.stop" \
        --out-json "$out_dir/bpf.json" &
    local lpid=$!
    wait_for_path "$sdir/loader.ready"

    touch "$sdir/go"
    wait_for_path "$sdir/a.done"
    wait_for_path "$sdir/b.done"
    touch "$sdir/loader.stop"
    wait "$lpid"
    touch "$sdir/release"
    docker wait vfp_demo_a vfp_demo_b >/dev/null

    cp "$sdir/a_bench.json" "$out_dir/a_bench.json"
    cp "$sdir/b_bench.json" "$out_dir/b_bench.json"
    docker rm -f vfp_demo_a vfp_demo_b >/dev/null 2>&1 || true
    rm -rf "$sdir"
    echo "[demo-guest] part2 completed -> $out_dir"
}

# =========================================================================
# Part 2-opt: Linux 5-State Kprobe Optimization Cliff (__x64_sys_pread64)
# =========================================================================
get_lo_probe() {
    case "${KERNEL_TAG}:$1" in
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
        *) echo "ERROR: unknown state ${KERNEL_TAG}:$1" >&2; exit 1 ;;
    esac
}

run_part2_opt() {
    local out_dir="$OUT_ROOT/part2_opt"
    mkdir -p "$out_dir"
    start_docker_in_guest

    cp "$WORK_DIR/src/hook_spectrum/spectrum_loader" /tmp/spectrum_loader
    cp "$WORK_DIR/src/hook_spectrum/ebpf_spectrum.bpf.o" /tmp/ebpf_spectrum.bpf.o
    chmod +x /tmp/spectrum_loader

    local csv="$out_dir/${KERNEL_TAG}.csv"
    echo "kernel,state,handler,probe_spec,p50_ns,p95_ns,opt_count,bpf_hits,status,kprobe_list" > "$csv"

    local iters=5000
    local warmup=500

    run_lo_one() {
        local st="$1" mode="$2" pspec="$3"
        local sdir="/tmp/sync_demo_lo_${st}_$$"
        rm -rf "$sdir"; mkdir -p "$sdir"
        local cname="vfp_demo_lo_${st}"
        docker rm -f "$cname" >/dev/null 2>&1 || true

        docker run -d --name "$cname" --network none --cpuset-cpus "$CPU_ID" \
            --tmpfs /bench:rw -v "$sdir:/sync" "$BENCH_IMAGE" \
            --syscall read --path /bench/target --warmup "$warmup" --iters "$iters" \
            --cpu "$CPU_ID" --label "lo_${st}" \
            --ready-file /sync/w.ready --go-file /sync/go \
            --done-dir /sync/w.done --release-file /sync/release \
            --summary-out /sync/sum.json >/dev/null

        wait_for_path "$sdir/w.ready"
        local pid
        pid=$(docker inspect --format '{{.State.Pid}}' "$cname")

        local lpid="" bpf_j="$sdir/bpf.json"
        if [ "$mode" != "off" ]; then
            run_pinned_cpu0 /tmp/spectrum_loader \
                --bpf /tmp/ebpf_spectrum.bpf.o --mode "$mode" \
                --pid "worker:$pid" --probe "$pspec" --wait-opt-ms 600 \
                --ready-file "$sdir/bpf.ready" --stop-file "$sdir/bpf.stop" \
                --out-json "$bpf_j"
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

        local p50 p95 ok fail opt=0 hits=0 klist="" status="OK"
        p50=$(jq -r '.p50_ns' "$sdir/sum.json")
        p95=$(jq -r '.p95_ns' "$sdir/sum.json")
        ok=$(jq -r '.ok_calls' "$sdir/sum.json")
        fail=$(jq -r '.fail_calls' "$sdir/sum.json")
        if [ "$mode" != "off" ]; then
            opt=$(jq -r '[.probes[].kprobe_list | select(contains("[OPTIMIZED]"))] | length' "$bpf_j")
            hits=$(jq -r '.targets[0].bpf_hits' "$bpf_j")
            klist=$(jq -r '.kprobe_list' "$bpf_j" | tr ',' ';')
        fi
        [ "$fail" != "0" ] || [ "$ok" != "$iters" ] && status="FAIL"
        echo "$KERNEL_TAG,$st,$mode,$pspec,$p50,$p95,$opt,$hits,$status,$klist" >> "$csv"

        docker rm -f "$cname" >/dev/null 2>&1 || true
        rm -rf "$sdir"
    }

    run_lo_one "off" "off" "-"
    for st in jump_opt boost_only_bb_jump boost_only_next_nb nonboost_emul no_opt_double_trap; do
        local pspec
        pspec=$(get_lo_probe "$st")
        run_lo_one "$st" "kprobe_empty" "$pspec"
        run_lo_one "$st" "kprobe_cgroup_hash" "$pspec"
    done
    echo "[demo-guest] part2-opt ($KERNEL_TAG) completed -> $csv"
}

# =========================================================================
# Part 3: Mid-Function VFS Observability + RingBuf 25x Wakeup Tuning
# =========================================================================
run_part3() {
    local out_dir="$OUT_ROOT/part3"
    rm -rf "$out_dir"; mkdir -p "$out_dir"
    start_docker_in_guest

    cp "$WORK_DIR/src/midfunc_observe/midfunc_loader" /tmp/midfunc_loader
    cp "$WORK_DIR/src/midfunc_observe/midfunc_observe.bpf.o" /tmp/midfunc_observe.bpf.o
    cp "$WORK_DIR/src/midfunc_observe/open_workload" /tmp/open_workload
    chmod +x /tmp/midfunc_loader /tmp/open_workload

    local sites="$EV_RO_DIR/midfunc_sites_${KERNEL_TAG}.json"
    local rcu_p ref_p est_p nd_off
    rcu_p=$(jq -r '.branches.rcu_fast.probe_spec' "$sites")
    ref_p=$(jq -r '.branches.ref_unlazy.probe_spec' "$sites")
    est_p=$(jq -r '.branches.estale_retry.probe_spec' "$sites")
    nd_off=$(jq -r '.nd_name_offset' "$sites")

    # 3A: Simultaneous 3-container VFS branch demo (1000 / 500 / 300)
    local sdir="/tmp/sync_demo_p3_branch_$$"
    rm -rf "$sdir"; mkdir -p "$sdir"
    for c in vfp_dmf_a vfp_dmf_b vfp_dmf_c; do docker rm -f "$c" >/dev/null 2>&1 || true; done

    docker run -d --name vfp_dmf_a --network none --tmpfs /bench:rw \
        -v /tmp/open_workload:/bin/open_workload:ro -v "$sdir:/sync" \
        --entrypoint /bin/open_workload "$BENCH_IMAGE" \
        --mode rcu --path /bench/fast_target --label rcu_fast \
        --warmup 500 --iters 1000 \
        --ready-file /sync/a.ready --go-file /sync/go --done-dir /sync/a.done \
        --release-file /sync/release --summary-out /sync/a_sum.json >/dev/null

    docker run -d --name vfp_dmf_b --network none --tmpfs /bench:rw \
        -v /tmp/open_workload:/bin/open_workload:ro -v "$sdir:/sync" \
        --entrypoint /bin/open_workload "$BENCH_IMAGE" \
        --mode create --path /bench/create_ref --label ref_fallback \
        --warmup 500 --iters 500 \
        --ready-file /sync/b.ready --go-file /sync/go --done-dir /sync/b.done \
        --release-file /sync/release --summary-out /sync/b_sum.json >/dev/null

    docker run -d --name vfp_dmf_c --network none --tmpfs /bench:rw \
        -v /tmp/open_workload:/bin/open_workload:ro -v "$sdir:/sync" \
        --entrypoint /bin/open_workload "$BENCH_IMAGE" \
        --mode enoent --path /bench/missing_secret --label err_enoent \
        --warmup 500 --iters 300 \
        --ready-file /sync/c.ready --go-file /sync/go --done-dir /sync/c.done \
        --release-file /sync/release --summary-out /sync/c_sum.json >/dev/null

    wait_for_path "$sdir/a.ready"
    wait_for_path "$sdir/b.ready"
    wait_for_path "$sdir/c.ready"
    local pa pb pc
    pa=$(docker inspect --format '{{.State.Pid}}' vfp_dmf_a)
    pb=$(docker inspect --format '{{.State.Pid}}' vfp_dmf_b)
    pc=$(docker inspect --format '{{.State.Pid}}' vfp_dmf_c)

    run_pinned_cpu0 /tmp/midfunc_loader \
        --bpf /tmp/midfunc_observe.bpf.o --mode midfunc \
        --rcu-probe "$rcu_p" --ref-probe "$ref_p" --estale-probe "$est_p" \
        --nd-name-off "$nd_off" --rb-mode batched --rb-kb 4096 --poll-ms 1 \
        --sample-events 6 \
        --pid "rcu_fast:$pa" --pid "ref_fallback:$pb" --pid "err_enoent:$pc" \
        --wait-opt-ms 600 --ready-file "$sdir/bpf.ready" \
        --stop-file "$sdir/bpf.stop" --out-json "$out_dir/branch_demo.json"
    local lpid=$!
    wait_for_path "$sdir/bpf.ready"
    touch "$sdir/go"
    wait_for_path "$sdir/a.done"
    wait_for_path "$sdir/b.done"
    wait_for_path "$sdir/c.done"
    touch "$sdir/bpf.stop"
    wait "$lpid"
    touch "$sdir/release"
    docker wait vfp_dmf_a vfp_dmf_b vfp_dmf_c >/dev/null
    for c in vfp_dmf_a vfp_dmf_b vfp_dmf_c; do docker rm -f "$c" >/dev/null 2>&1 || true; done
    rm -rf "$sdir"

    # 3B: 4 RingBuf / Hook Modes comparison (1000 iters each)
    for spec in \
        "fentry_fexit_hist:fentry_fexit:none" \
        "midfunc_hist:midfunc:none" \
        "midfunc_rb_batched:midfunc:batched" \
        "midfunc_rb_wakeup:midfunc:wakeup"; do
        IFS=':' read -r cfg mode rbm <<< "$spec"
        local bdir="/tmp/sync_demo_p3_${cfg}_$$"
        rm -rf "$bdir"; mkdir -p "$bdir"
        local cname="vfp_dmf_${cfg}"
        docker rm -f "$cname" >/dev/null 2>&1 || true

        docker run -d --name "$cname" --network none --cpuset-cpus "$CPU_ID" --tmpfs /bench:rw \
            -v /tmp/open_workload:/bin/open_workload:ro -v "$bdir:/sync" \
            --entrypoint /bin/open_workload "$BENCH_IMAGE" \
            --mode rcu --path /bench/fast_target --label "$cfg" \
            --warmup 200 --iters 1000 --cpu "$CPU_ID" \
            --ready-file /sync/w.ready --go-file /sync/go --done-dir /sync/w.done \
            --release-file /sync/release --summary-out /sync/w_sum.json >/dev/null

        wait_for_path "$bdir/w.ready"
        local wpid
        wpid=$(docker inspect --format '{{.State.Pid}}' "$cname")

        run_pinned_cpu0 /tmp/midfunc_loader \
            --bpf /tmp/midfunc_observe.bpf.o --mode "$mode" \
            --rcu-probe "$rcu_p" --ref-probe "$ref_p" --estale-probe "$est_p" \
            --nd-name-off "$nd_off" --rb-mode "$rbm" --rb-kb 4096 --poll-ms 1 \
            --sample-events 2 --pid "worker:$wpid" --wait-opt-ms 600 \
            --ready-file "$bdir/bpf.ready" --stop-file "$bdir/bpf.stop" \
            --out-json "$out_dir/${cfg}_bpf.json"
        local blpid=$!
        wait_for_path "$bdir/bpf.ready"
        touch "$bdir/go"
        wait_for_path "$bdir/w.done"
        touch "$bdir/bpf.stop"
        wait "$blpid"
        touch "$bdir/release"
        docker wait "$cname" >/dev/null
        cp "$bdir/w_sum.json" "$out_dir/${cfg}_bench.json"
        docker rm -f "$cname" >/dev/null 2>&1 || true
        rm -rf "$bdir"
    done
    echo "[demo-guest] part3 completed -> $out_dir"
}

# =========================================================================
# Part 4: Mini-Tetragon 20-Rule Active Blocking + Intel Hardware vPMU
# =========================================================================
run_part4() {
    local out_dir="$OUT_ROOT/part4"
    rm -rf "$out_dir"; mkdir -p "$out_dir"
    start_docker_in_guest

    cp "$WORK_DIR/src/runtime_security/sec_loader" /tmp/sec_loader
    cp "$WORK_DIR/src/runtime_security/runtime_sec.bpf.o" /tmp/runtime_sec.bpf.o
    cp "$WORK_DIR/src/runtime_security/sec_attacker" /tmp/sec_attacker
    cp "$WORK_DIR/src/pmu_diagnosis/pmu_loader" /tmp/pmu_loader
    cp "$WORK_DIR/src/pmu_diagnosis/pmu_diag.bpf.o" /tmp/pmu_diag.bpf.o
    chmod +x /tmp/sec_loader /tmp/sec_attacker /tmp/pmu_loader

    local sites="$EV_RO_DIR/security_sites_${KERNEL_TAG}.json"
    local rule_args=()
    local i=0
    while [ "$i" -lt 20 ]; do
        local kind dom spec rkind="silent"
        kind=$(jq -r --argjson i "$i" '.rules[$i].kind' "$sites")
        dom=$(jq -r --argjson i "$i" '.rules[$i].domain' "$sites")
        spec=$(jq -r --argjson i "$i" '.rules[$i].probe_spec' "$sites")
        if [ "$kind" = "open_inspect" ]; then
            rkind="open_inspect"
        elif [ "$kind" = "audit_alert" ]; then
            case "$dom" in
                EXECVE)    rkind="exec" ;;
                PRIVILEGE) rkind="priv" ;;
                ESCAPE)    rkind="escape" ;;
            esac
        fi
        rule_args+=(--rule "${rkind}:${spec}")
        i=$((i + 1))
    done

    # 4A: 20-rule Mini-Tetragon + cgroup/connect4 active blocking
    local sdir="/tmp/sync_demo_p4_sec_$$"
    rm -rf "$sdir"; mkdir -p "$sdir"
    docker rm -f vfp_dsec_benign vfp_dsec_attack >/dev/null 2>&1 || true

    docker run -d --name vfp_dsec_benign --network none --tmpfs /bench:rw \
        -v /tmp/sec_attacker:/bin/sec_attacker:ro -v "$sdir:/sync" \
        --entrypoint /bin/sec_attacker "$BENCH_IMAGE" \
        --mode benign --ready-file /sync/b.ready --go-file /sync/go \
        --done-dir /sync/b.done --release-file /sync/release --out-json /sync/b_out.json >/dev/null

    docker run -d --name vfp_dsec_attack --network none --security-opt seccomp=unconfined --tmpfs /bench:rw \
        -v /tmp/sec_attacker:/bin/sec_attacker:ro -v "$sdir:/sync" \
        --entrypoint /bin/sec_attacker "$BENCH_IMAGE" \
        --mode attack --ready-file /sync/a.ready --go-file /sync/go \
        --done-dir /sync/a.done --release-file /sync/release --out-json /sync/a_out.json >/dev/null

    wait_for_path "$sdir/b.ready"
    wait_for_path "$sdir/a.ready"
    local pb pa
    pb=$(docker inspect --format '{{.State.Pid}}' vfp_dsec_benign)
    pa=$(docker inspect --format '{{.State.Pid}}' vfp_dsec_attack)

    run_pinned_cpu0 /tmp/sec_loader \
        --bpf /tmp/runtime_sec.bpf.o "${rule_args[@]}" \
        --cgroup-net --pid "benign:${pb}:0" --pid "attacker:${pa}:9999" \
        --wait-opt-ms 600 --ready-file "$sdir/bpf.ready" \
        --stop-file "$sdir/bpf.stop" --out-json "$out_dir/sec_bpf.json"
    local lpid=$!
    wait_for_path "$sdir/bpf.ready"
    touch "$sdir/go"
    wait_for_path "$sdir/b.done"
    wait_for_path "$sdir/a.done"
    touch "$sdir/bpf.stop"
    wait "$lpid"
    touch "$sdir/release"
    docker wait vfp_dsec_benign vfp_dsec_attack >/dev/null

    cp "$sdir/b_out.json" "$out_dir/sec_benign.json"
    cp "$sdir/a_out.json" "$out_dir/sec_attacker.json"
    docker rm -f vfp_dsec_benign vfp_dsec_attack >/dev/null 2>&1 || true
    rm -rf "$sdir"

    # 4B: Hardware vPMU across 5 unprobed syscalls (5,000 iters each)
    for sp in "getpid:39:-1" "read:17:-1" "statx:332:-1" "openat:257:-1" "mmap_munmap:9:11"; do
        IFS=':' read -r sc nr1 nr2 <<< "$sp"
        local pdir="/tmp/sync_demo_p4_pmu_${sc}_$$"
        rm -rf "$pdir"; mkdir -p "$pdir"
        local cname="vfp_dpmu_${sc}"
        docker rm -f "$cname" >/dev/null 2>&1 || true

        docker run -d --name "$cname" --network none --cpuset-cpus "$CPU_ID" \
            --tmpfs /bench:rw -v "$pdir:/sync" "$BENCH_IMAGE" \
            --syscall "$sc" --path /bench/pmu_target --warmup 200 --iters 5000 \
            --cpu "$CPU_ID" --label "pmu_${sc}" \
            --ready-file /sync/w.ready --go-file /sync/go \
            --done-dir /sync/w.done --release-file /sync/release \
            --summary-out /sync/w_sum.json >/dev/null

        wait_for_path "$pdir/w.ready"
        local pid
        pid=$(docker inspect --format '{{.State.Pid}}' "$cname")

        run_pinned_cpu0 /tmp/pmu_loader \
            --bpf /tmp/pmu_diag.bpf.o --pid "$pid" --nr1 "$nr1" --nr2 "$nr2" \
            --cpu "$CPU_ID" --ready-file "$pdir/pmu.ready" --stop-file "$pdir/pmu.stop" \
            --out-json "$out_dir/pmu_${sc}.json"
        local plpid=$!
        wait_for_path "$pdir/pmu.ready"
        touch "$pdir/go"
        wait_for_path "$pdir/w.done"
        touch "$pdir/pmu.stop"
        wait "$plpid"
        touch "$pdir/release"
        docker wait "$cname" >/dev/null
        cp "$pdir/w_sum.json" "$out_dir/pmu_${sc}_bench.json"
        docker rm -f "$cname" >/dev/null 2>&1 || true
        rm -rf "$pdir"
    done
    echo "[demo-guest] part4 completed -> $out_dir"
}

# =========================================================================
# Part 5: Uno-kprobe Vulnerability Audit & eBPF Defense-in-Depth Mitigation
# =========================================================================
run_part5() {
    local out_dir="$OUT_ROOT/part5"
    rm -rf "$out_dir"; mkdir -p "$out_dir"
    start_docker_in_guest

    cp "$WORK_DIR/src/uno_vuln_guard/vuln_guard_loader" /tmp/vuln_guard_loader
    cp "$WORK_DIR/src/uno_vuln_guard/uno_vuln_guard.bpf.o" /tmp/uno_vuln_guard.bpf.o
    cp "$WORK_DIR/src/hook_spectrum/spectrum_loader" /tmp/spectrum_loader
    cp "$WORK_DIR/src/hook_spectrum/ebpf_spectrum.bpf.o" /tmp/ebpf_spectrum.bpf.o
    chmod +x /tmp/vuln_guard_loader /tmp/spectrum_loader

    # Exp B: SMAP EFLAGS.AC == 1 live detection & fail-closed guard
    local sdir="/tmp/sync_demo_p5_smap_$$"
    rm -rf "$sdir"; mkdir -p "$sdir"
    docker rm -f vfp_dv_smap >/dev/null 2>&1 || true

    docker run -d --name vfp_dv_smap --network none --cpuset-cpus "$CPU_ID" \
        --tmpfs /bench:rw -v "$sdir:/sync" "$BENCH_IMAGE" \
        --syscall openat --path /bench/target --warmup 500 --iters 5000 \
        --cpu "$CPU_ID" --label smap_demo \
        --ready-file /sync/w.ready --go-file /sync/go \
        --done-dir /sync/w.done --release-file /sync/release \
        --summary-out /sync/sum.json >/dev/null

    wait_for_path "$sdir/w.ready"
    local pid
    pid=$(docker inspect --format '{{.State.Pid}}' vfp_dv_smap)

    run_pinned_cpu0 /tmp/vuln_guard_loader \
        --bpf /tmp/uno_vuln_guard.bpf.o --mode smap \
        --probe "strncpy_from_user+0xc1" --pid "$pid" --smap-guard 1 \
        --wait-opt-ms 650 --ready-file "$sdir/bpf.ready" \
        --stop-file "$sdir/bpf.stop" --out-json "$out_dir/smap.json"
    local lpid=$!
    wait_for_path "$sdir/bpf.ready"
    touch "$sdir/go"
    wait_for_path "$sdir/w.done"
    touch "$sdir/bpf.stop"
    wait "$lpid"
    touch "$sdir/release"
    docker wait vfp_dv_smap >/dev/null
    docker rm -f vfp_dv_smap >/dev/null 2>&1 || true
    rm -rf "$sdir"

    # Exp A: TOCTOU blind window (3 trials x 250,000 openat)
    for tr in 1 2 3; do
        local tdir="/tmp/sync_demo_p5_toctou_${tr}_$$"
        rm -rf "$tdir"; mkdir -p "$tdir"
        local cname="vfp_dv_toctou_${tr}"
        docker rm -f "$cname" >/dev/null 2>&1 || true

        docker run -d --name "$cname" --network none --cpuset-cpus "$CPU_ID" \
            --tmpfs /bench:rw -v "$tdir:/sync" "$BENCH_IMAGE" \
            --syscall openat --path /bench/target --warmup 1000 --iters 250000 \
            --cpu "$CPU_ID" --label "toctou_t${tr}" \
            --ready-file /sync/w.ready --go-file /sync/go \
            --done-dir /sync/w.done --release-file /sync/release \
            --summary-out /sync/sum.json >/dev/null

        wait_for_path "$tdir/w.ready"
        pid=$(docker inspect --format '{{.State.Pid}}' "$cname")

        run_pinned_cpu0 /tmp/vuln_guard_loader \
            --bpf /tmp/uno_vuln_guard.bpf.o --mode toctou \
            --probe "do_filp_open+0xb0" --pid "$pid" --cycles 8 --wait-opt-ms 650 --mitigate 1 \
            --ready-file "$tdir/bpf.ready" --stop-file "$tdir/bpf.stop" \
            --out-json "$out_dir/toctou_t${tr}.json"
        lpid=$!
        wait_for_path "$tdir/bpf.ready"
        touch "$tdir/go"
        wait_for_path "$tdir/w.done"
        touch "$tdir/bpf.stop"
        wait "$lpid"
        touch "$tdir/release"
        docker wait "$cname" >/dev/null
        docker rm -f "$cname" >/dev/null 2>&1 || true
        rm -rf "$tdir"
    done

    # Exp C: Live kernel blacklist proof + 1,047 branch-bypass guard
    {
        echo "=== grep kprobe_nop /sys/kernel/debug/kprobes/blacklist ==="
        grep "kprobe_nop" /sys/kernel/debug/kprobes/blacklist || true
        echo "=== grep kprobe_nop /proc/kallsyms ==="
        grep " kprobe_nop_" /proc/kallsyms || true
    } > "$out_dir/blacklist_proof.txt"

    /tmp/vuln_guard_loader \
        --bpf /tmp/uno_vuln_guard.bpf.o --mode bypass_guard \
        --probe "migrate_pages+0x10ab" \
        --blacklist "$EV_RO_DIR/uno_bypass_blacklist.txt" \
        --wait-opt-ms 650 --out-json "$out_dir/bypass_guard.json"

    # Exp D: Guard overhead (5 rounds x 50,000 openat, warmup 2,000 — matches formal Exp D)
    local ovh_csv="$out_dir/overhead.csv"
    echo "mode,round,p50_ns,p95_ns,fentry_calls,kprobe_hits,status" > "$ovh_csv"
    for r in 1 2 3 4 5; do
        for m in off uno_kprobe_only uno_plus_vuln_guard; do
            local odir="/tmp/sync_demo_p5_ovh_${m}_${r}_$$"
            rm -rf "$odir"; mkdir -p "$odir"
            local cname="vfp_dv_ovh_${m}_${r}"
            docker rm -f "$cname" >/dev/null 2>&1 || true

            docker run -d --name "$cname" --network none --cpuset-cpus "$CPU_ID" \
                --tmpfs /bench:rw -v "$odir:/sync" "$BENCH_IMAGE" \
                --syscall openat --path /bench/target --warmup 2000 --iters 50000 \
                --cpu "$CPU_ID" --label "ovh_${m}_${r}" \
                --ready-file /sync/w.ready --go-file /sync/go \
                --done-dir /sync/w.done --release-file /sync/release \
                --summary-out /sync/sum.json >/dev/null

            wait_for_path "$odir/w.ready"
            pid=$(docker inspect --format '{{.State.Pid}}' "$cname")

            local olpid="" bpf_j="$odir/bpf.json"
            if [ "$m" = "uno_kprobe_only" ]; then
                run_pinned_cpu0 /tmp/spectrum_loader \
                    --bpf /tmp/ebpf_spectrum.bpf.o --mode kprobe_cgroup_hash \
                    --pid "worker:$pid" --probe "do_filp_open+0xb0" \
                    --wait-opt-ms 600 --ready-file "$odir/bpf.ready" \
                    --stop-file "$odir/bpf.stop" --out-json "$bpf_j"
                olpid=$!
                wait_for_path "$odir/bpf.ready"
            elif [ "$m" = "uno_plus_vuln_guard" ]; then
                run_pinned_cpu0 /tmp/vuln_guard_loader \
                    --bpf /tmp/uno_vuln_guard.bpf.o --mode overhead \
                    --probe "do_filp_open+0xb0" --pid "$pid" --mitigate 1 \
                    --wait-opt-ms 600 --ready-file "$odir/bpf.ready" \
                    --stop-file "$odir/bpf.stop" --out-json "$bpf_j"
                olpid=$!
                wait_for_path "$odir/bpf.ready"
            fi

            touch "$odir/go"
            wait_for_path "$odir/w.done"
            if [ -n "$olpid" ]; then
                touch "$odir/bpf.stop"
                wait "$olpid"
            fi
            touch "$odir/release"
            docker wait "$cname" >/dev/null

            local p50 p95 ok fail fc=0 kh=0 st="OK"
            p50=$(jq -r '.p50_ns' "$odir/sum.json")
            p95=$(jq -r '.p95_ns' "$odir/sum.json")
            ok=$(jq -r '.ok_calls' "$odir/sum.json")
            fail=$(jq -r '.fail_calls' "$odir/sum.json")
            if [ "$m" = "uno_kprobe_only" ]; then
                kh=$(jq -r '.targets[0].bpf_hits' "$bpf_j")
            elif [ "$m" = "uno_plus_vuln_guard" ]; then
                fc=$(jq -r '.fentry_total_calls' "$bpf_j")
                kh=$(jq -r '.kprobe_total_hits' "$bpf_j")
            fi
            [ "$fail" != "0" ] || [ "$ok" != "50000" ] && st="FAIL"
            echo "$m,$r,$p50,$p95,$fc,$kh,$st" >> "$ovh_csv"
            docker rm -f "$cname" >/dev/null 2>&1 || true
            rm -rf "$odir"
        done
    done
    echo "[demo-guest] part5 completed -> $out_dir"
}

case "$DEMO_PART" in
    part2)     run_part2 ;;
    part2-opt) run_part2_opt ;;
    part3)     run_part3 ;;
    part4)     run_part4 ;;
    part5)     run_part5 ;;
    *)
        echo "Unknown DEMO_PART: $DEMO_PART" >&2
        exit 2
        ;;
esac
