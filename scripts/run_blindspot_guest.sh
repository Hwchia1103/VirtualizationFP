#!/usr/bin/env bash
set -euo pipefail

# Runs INSIDE the QEMU guest to execute the 3 blindspot eBPF experiments:
#   1. smoke               : Fast functional verification of all non-emul sites, hooks, and handler tiers
#   2. short-nonemul       : getpid (N=0,1,2), read (N=0,1,3,5), openat (N=0,1,3,5) on non-emulatable sites
#   3. hook-spectrum       : openat() across 8 hook types (off, raw_tp, tp, fentry, kprobe_entry, kprobe_multi, mid_callq, mid_nonemul)
#   4. handler-attribution : Progressive handler tiers (off, empty, array, cgroup_hash, ringbuf) on read & openat
#   5. all                 : Run short-nonemul + hook-spectrum + handler-attribution in one guest session

EXP_MODE="${1:?Usage: $0 <smoke|short-nonemul|hook-spectrum|handler-attribution|all>}"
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

# Copy loader & bpf object to local tmpfs to avoid 9p runtime latency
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

get_nonemul_probe() {
    local sc="$1"
    local idx="$2"
    local jfile="$EV_DIR/nonemul_sites_${KERNEL_TAG}.json"
    jq -r --arg sc "$sc" --argjson i "$idx" '.syscalls[$sc][$i].probe_spec' "$jfile"
}

get_callq_probe() {
    local jfile="$EV_DIR/probe_point_${KERNEL_TAG}.json"
    jq -r '.probe_spec' "$jfile"
}

get_read_callq_probe() {
    case "$KERNEL_TAG" in
        baseline-clang16) echo "__x64_sys_pread64+0x67" ;;
        uno)              echo "__x64_sys_pread64+0x85" ;;
        *)                echo "__x64_sys_pread64+0x67" ;;
    esac
}

# Core single-round runner
# Sets globals: R_OK R_FAIL R_P50 R_P95 R_MEAN R_HITS R_TOTAL R_OPT R_RB_SUB R_RB_DROP R_RB_CONS R_KLIST R_STATUS
run_one_case() {
    local tag="$1"
    local syscall="$2"
    local bpf_mode="$3"     # "off" or spectrum_loader --mode value
    local round="$4"
    local iters="$5"
    local probes_csv="$6"   # comma-separated sym+off list, or "-"
    local fentry_sym="${7:-do_filp_open}"

    local sync_dir="/tmp/sync_${tag}_r${round}_$$"
    rm -rf "$sync_dir"
    mkdir -p "$sync_dir"

    local cname="vfp_bs_${tag}_r${round}"
    docker rm -f "$cname" >/dev/null 2>&1 || true

    local sum_json="$RAW_DIR/${tag}_${KERNEL_TAG}_r${round}_bench.json"
    local bpf_json="$RAW_DIR/${tag}_${KERNEL_TAG}_r${round}_bpf.json"
    rm -f "$sum_json" "$bpf_json"

    docker run -d --name "$cname" \
        --network none \
        --cpuset-cpus "$CPU_ID" \
        --tmpfs /bench:rw \
        -v "$sync_dir:/sync" \
        "$BENCH_IMAGE" \
        --syscall "$syscall" \
        --path /bench/target \
        --warmup "$WARMUP" \
        --iters "$iters" \
        --cpu "$CPU_ID" \
        --label "${tag}_r${round}" \
        --ready-file /sync/bench.ready \
        --go-file /sync/go \
        --done-dir /sync/bench.done \
        --release-file /sync/release \
        --summary-out /sync/bench_summary.json >/dev/null

    wait_for_path "$sync_dir/bench.ready"
    local pid
    pid=$(docker inspect --format '{{.State.Pid}}' "$cname")

    local loader_pid=""
    local num_probes=0
    if [ "$bpf_mode" != "off" ]; then
        local args=(
            --bpf "$BPF_OBJ"
            --mode "$bpf_mode"
            --fentry-sym "$fentry_sym"
            --pid "worker:$pid"
            --wait-opt-ms 600
            --ready-file "$sync_dir/bpf.ready"
            --stop-file "$sync_dir/bpf.stop"
            --out-json "$bpf_json"
        )
        if [ "$probes_csv" != "-" ] && [ -n "$probes_csv" ]; then
            local _old_ifs="$IFS"
            local p
            IFS=','
            for p in $probes_csv; do
                args+=(--probe "$p")
                num_probes=$((num_probes + 1))
            done
            IFS="$_old_ifs"
        else
            num_probes=1
        fi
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
    R_TOTAL=0
    R_OPT=0
    R_RB_SUB=0
    R_RB_DROP=0
    R_RB_CONS=0
    R_KLIST=""

    if [ "$bpf_mode" != "off" ]; then
        R_HITS=$(jq -r '.targets[0].bpf_hits' "$bpf_json")
        R_TOTAL=$(jq -r '.global_total_hits' "$bpf_json")
        R_OPT=$(jq -r '[.probes[].kprobe_list | select(contains("[OPTIMIZED]"))] | length' "$bpf_json")
        R_RB_SUB=$(jq -r '.ringbuf_submitted' "$bpf_json")
        R_RB_DROP=$(jq -r '.ringbuf_dropped' "$bpf_json")
        R_RB_CONS=$(jq -r '.ringbuf_consumed' "$bpf_json")
        R_KLIST=$(jq -r '.kprobe_list' "$bpf_json" | tr ',' ';')
    fi

    local expected=$((R_OK * num_probes))
    R_STATUS="OK"
    if [ "$R_FAIL" != "0" ] || [ "$R_OK" != "$iters" ]; then
        R_STATUS="FAIL_SYSCALL"
    elif [ "$bpf_mode" = "kprobe_empty" ]; then
        R_STATUS="OK"
    elif [ "$bpf_mode" = "kprobe_array" ]; then
        if [ "$R_TOTAL" -lt "$expected" ]; then
            R_STATUS="FAIL_ARRAY_HITS"
        fi
    elif [ "$bpf_mode" != "off" ]; then
        if [ "$R_HITS" != "$expected" ]; then
            R_STATUS="FAIL_HITS(${R_HITS}!=${expected})"
        elif [ "$bpf_mode" = "kprobe_ringbuf" ] && [ "$R_RB_SUB" != "$expected" ]; then
            R_STATUS="FAIL_RB(${R_RB_SUB}!=${expected},drop=${R_RB_DROP})"
        fi
    fi
}

# ---------------------------------------------------------------------------
# 1. Smoke test: verify every probe site, hook type, and handler tier
# ---------------------------------------------------------------------------
run_smoke() {
    local smoke_iters=2000
    echo "=== [SMOKE] Kernel=$KERNEL_TAG iters=$smoke_iters ==="

    local gp0 gp1
    gp0=$(get_nonemul_probe getpid 0)
    gp1=$(get_nonemul_probe getpid 1)
    run_one_case "smk_getpid2" "getpid" "kprobe_cgroup_hash" 1 "$smoke_iters" "${gp0},${gp1}"
    echo "  [getpid N=2] $R_STATUS p50=${R_P50}ns hits=$R_HITS opt=$R_OPT/2 ($R_KLIST)"

    local rd_list=""
    for i in 0 1 2 3 4; do
        local s
        s=$(get_nonemul_probe read "$i")
        rd_list="${rd_list:+${rd_list},}${s}"
    done
    run_one_case "smk_read5" "read" "kprobe_cgroup_hash" 1 "$smoke_iters" "$rd_list"
    echo "  [read   N=5] $R_STATUS p50=${R_P50}ns hits=$R_HITS opt=$R_OPT/5 ($R_KLIST)"

    local op_list=""
    for i in 0 1 2 3 4; do
        local s
        s=$(get_nonemul_probe openat "$i")
        op_list="${op_list:+${op_list},}${s}"
    done
    run_one_case "smk_openat5" "openat" "kprobe_cgroup_hash" 1 "$smoke_iters" "$op_list"
    echo "  [openat N=5] $R_STATUS p50=${R_P50}ns hits=$R_HITS opt=$R_OPT/5 ($R_KLIST)"

    local callq_p nonemul_op0 nonemul_rd0
    callq_p=$(get_callq_probe)
    nonemul_op0=$(get_nonemul_probe openat 0)
    nonemul_rd0=$(get_nonemul_probe read 0)

    for m in raw_tp_openat tp_openat fentry; do
        run_one_case "smk_${m}" "openat" "$m" 1 "$smoke_iters" "-" "do_filp_open"
        echo "  [hook $m] $R_STATUS p50=${R_P50}ns hits=$R_HITS"
    done
    run_one_case "smk_kp_entry" "openat" "kprobe_cgroup_hash" 1 "$smoke_iters" "do_filp_open+0x0"
    echo "  [hook kprobe_entry] $R_STATUS p50=${R_P50}ns hits=$R_HITS ($R_KLIST)"
    run_one_case "smk_kp_multi" "openat" "kprobe_multi" 1 "$smoke_iters" "do_filp_open"
    echo "  [hook kprobe_multi] $R_STATUS p50=${R_P50}ns hits=$R_HITS"
    run_one_case "smk_kp_callq" "openat" "kprobe_cgroup_hash" 1 "$smoke_iters" "$callq_p"
    echo "  [hook mid_callq] $R_STATUS p50=${R_P50}ns hits=$R_HITS opt=$R_OPT/1 ($R_KLIST)"
    run_one_case "smk_kp_nonemul" "openat" "kprobe_cgroup_hash" 1 "$smoke_iters" "$nonemul_op0"
    echo "  [hook mid_nonemul] $R_STATUS p50=${R_P50}ns hits=$R_HITS opt=$R_OPT/1 ($R_KLIST)"

    for tier in kprobe_empty kprobe_array kprobe_cgroup_hash kprobe_ringbuf; do
        run_one_case "smk_tier_${tier}" "read" "$tier" 1 "$smoke_iters" "$nonemul_rd0"
        echo "  [tier $tier on read] $R_STATUS p50=${R_P50}ns hits=$R_HITS total=$R_TOTAL rb=$R_RB_SUB/$R_RB_CONS drop=$R_RB_DROP opt=$R_OPT/1"
    done
}

# ---------------------------------------------------------------------------
# 2. Exp 1: Short syscalls + Non-emulatable double-trap multi-probe scaling
# ---------------------------------------------------------------------------
run_short_nonemul() {
    local out_csv="$RES_DIR/nonemul_scaling_rounds.csv"
    if [ ! -f "$out_csv" ]; then
        echo "kernel,syscall,num_probes,round,iters,ok_calls,fail_calls,bpf_hits,opt_probes,mean_ns,p50_ns,p95_ns,status" > "$out_csv"
    fi

    # Build probe CSV prefixes for each syscall
    local gp1 gp2
    gp1=$(get_nonemul_probe getpid 0)
    gp2="${gp1},$(get_nonemul_probe getpid 1)"

    local rd1 rd3 rd5
    rd1=$(get_nonemul_probe read 0)
    rd3="${rd1},$(get_nonemul_probe read 1),$(get_nonemul_probe read 2)"
    rd5="${rd3},$(get_nonemul_probe read 3),$(get_nonemul_probe read 4)"

    local op1 op3 op5
    op1=$(get_nonemul_probe openat 0)
    op3="${op1},$(get_nonemul_probe openat 1),$(get_nonemul_probe openat 2)"
    op5="${op3},$(get_nonemul_probe openat 3),$(get_nonemul_probe openat 4)"

    for r in $(seq 1 "$ROUNDS"); do
        # getpid: N=0, 1, 2
        for n in 0 1 2; do
            local mode="kprobe_cgroup_hash" plist="-"
            [ "$n" = "0" ] && mode="off"
            [ "$n" = "1" ] && plist="$gp1"
            [ "$n" = "2" ] && plist="$gp2"
            run_one_case "ne_getpid_n${n}" "getpid" "$mode" "$r" "$ITERS" "$plist"
            echo "$KERNEL_TAG,getpid,$n,$r,$ITERS,$R_OK,$R_FAIL,$R_HITS,$R_OPT,$R_MEAN,$R_P50,$R_P95,$R_STATUS" >> "$out_csv"
            echo "[short-nonemul] $KERNEL_TAG getpid N=$n r=$r ($R_STATUS): p50=${R_P50}ns p95=${R_P95}ns hits=$R_HITS opt=$R_OPT/$n"
        done

        # read (pread64): N=0, 1, 3, 5
        for n in 0 1 3 5; do
            local mode="kprobe_cgroup_hash" plist="-"
            [ "$n" = "0" ] && mode="off"
            [ "$n" = "1" ] && plist="$rd1"
            [ "$n" = "3" ] && plist="$rd3"
            [ "$n" = "5" ] && plist="$rd5"
            run_one_case "ne_read_n${n}" "read" "$mode" "$r" "$ITERS" "$plist"
            echo "$KERNEL_TAG,read,$n,$r,$ITERS,$R_OK,$R_FAIL,$R_HITS,$R_OPT,$R_MEAN,$R_P50,$R_P95,$R_STATUS" >> "$out_csv"
            echo "[short-nonemul] $KERNEL_TAG read   N=$n r=$r ($R_STATUS): p50=${R_P50}ns p95=${R_P95}ns hits=$R_HITS opt=$R_OPT/$n"
        done

        # openat: N=0, 1, 3, 5
        for n in 0 1 3 5; do
            local mode="kprobe_cgroup_hash" plist="-"
            [ "$n" = "0" ] && mode="off"
            [ "$n" = "1" ] && plist="$op1"
            [ "$n" = "3" ] && plist="$op3"
            [ "$n" = "5" ] && plist="$op5"
            run_one_case "ne_openat_n${n}" "openat" "$mode" "$r" "$ITERS" "$plist"
            echo "$KERNEL_TAG,openat,$n,$r,$ITERS,$R_OK,$R_FAIL,$R_HITS,$R_OPT,$R_MEAN,$R_P50,$R_P95,$R_STATUS" >> "$out_csv"
            echo "[short-nonemul] $KERNEL_TAG openat N=$n r=$r ($R_STATUS): p50=${R_P50}ns p95=${R_P95}ns hits=$R_HITS opt=$R_OPT/$n"
        done
    done
}

# ---------------------------------------------------------------------------
# 3. Exp 2: Full eBPF Hook Spectrum on openat() container counting
# ---------------------------------------------------------------------------
run_hook_spectrum() {
    local out_csv="$RES_DIR/hook_spectrum_rounds.csv"
    if [ ! -f "$out_csv" ]; then
        echo "kernel,syscall,hook,round,iters,ok_calls,fail_calls,bpf_hits,opt_probes,mean_ns,p50_ns,p95_ns,kprobe_info,status" > "$out_csv"
    fi

    local callq_op nonemul_op0 callq_rd nonemul_rd0
    callq_op=$(get_callq_probe)
    nonemul_op0=$(get_nonemul_probe openat 0)
    callq_rd=$(get_read_callq_probe)
    nonemul_rd0=$(get_nonemul_probe read 0)

    local hooks_op=(off raw_tp_openat tp_openat fentry kprobe_entry kprobe_multi kprobe_mid_callq kprobe_mid_nonemul)
    local hooks_rd=(off fentry kprobe_entry kprobe_multi kprobe_mid_callq kprobe_mid_nonemul)

    for r in $(seq 1 "$ROUNDS"); do
        for h in "${hooks_op[@]}"; do
            local mode="$h" plist="-"
            case "$h" in
                off)                mode="off";                plist="-" ;;
                raw_tp_openat)      mode="raw_tp_openat";      plist="-" ;;
                tp_openat)          mode="tp_openat";          plist="-" ;;
                fentry)             mode="fentry";             plist="-" ;;
                kprobe_entry)       mode="kprobe_cgroup_hash"; plist="do_filp_open+0x0" ;;
                kprobe_multi)       mode="kprobe_multi";       plist="do_filp_open" ;;
                kprobe_mid_callq)   mode="kprobe_cgroup_hash"; plist="$callq_op" ;;
                kprobe_mid_nonemul) mode="kprobe_cgroup_hash"; plist="$nonemul_op0" ;;
            esac
            run_one_case "sp_op_${h}" "openat" "$mode" "$r" "$ITERS" "$plist" "do_filp_open"
            echo "$KERNEL_TAG,openat,$h,$r,$ITERS,$R_OK,$R_FAIL,$R_HITS,$R_OPT,$R_MEAN,$R_P50,$R_P95,$R_KLIST,$R_STATUS" >> "$out_csv"
            echo "[hook-spectrum] $KERNEL_TAG openat hook=$h r=$r ($R_STATUS): p50=${R_P50}ns p95=${R_P95}ns hits=$R_HITS opt=$R_OPT"
        done

        for h in "${hooks_rd[@]}"; do
            local mode="$h" plist="-"
            case "$h" in
                off)                mode="off";                plist="-" ;;
                fentry)             mode="fentry";             plist="-" ;;
                kprobe_entry)       mode="kprobe_cgroup_hash"; plist="__x64_sys_pread64+0x0" ;;
                kprobe_multi)       mode="kprobe_multi";       plist="__x64_sys_pread64" ;;
                kprobe_mid_callq)   mode="kprobe_cgroup_hash"; plist="$callq_rd" ;;
                kprobe_mid_nonemul) mode="kprobe_cgroup_hash"; plist="$nonemul_rd0" ;;
            esac
            run_one_case "sp_rd_${h}" "read" "$mode" "$r" "$ITERS" "$plist" "__x64_sys_pread64"
            echo "$KERNEL_TAG,read,$h,$r,$ITERS,$R_OK,$R_FAIL,$R_HITS,$R_OPT,$R_MEAN,$R_P50,$R_P95,$R_KLIST,$R_STATUS" >> "$out_csv"
            echo "[hook-spectrum] $KERNEL_TAG read   hook=$h r=$r ($R_STATUS): p50=${R_P50}ns p95=${R_P95}ns hits=$R_HITS opt=$R_OPT"
        done
    done
}

# ---------------------------------------------------------------------------
# 4. Exp 3: Progressive Handler Cost Attribution
# ---------------------------------------------------------------------------
run_handler_attribution() {
    local out_csv="$RES_DIR/handler_attribution_rounds.csv"
    if [ ! -f "$out_csv" ]; then
        echo "kernel,syscall,probe_kind,tier,round,iters,ok_calls,fail_calls,bpf_hits,global_hits,rb_sub,rb_drop,rb_cons,opt_probes,mean_ns,p50_ns,p95_ns,status" > "$out_csv"
    fi

    local rd_ne rd_cq op_ne op_cq
    rd_ne=$(get_nonemul_probe read 0)
    rd_cq=$(get_read_callq_probe)
    op_ne=$(get_nonemul_probe openat 0)
    op_cq=$(get_callq_probe)

    local tiers=(off kprobe_empty kprobe_array kprobe_cgroup_hash kprobe_ringbuf)

    for r in $(seq 1 "$ROUNDS"); do
        # Case A: read on non-emulatable double-trap site (highest signal-to-noise!)
        for t in "${tiers[@]}"; do
            local plist="$rd_ne"
            [ "$t" = "off" ] && plist="-"
            run_one_case "attr_rd_ne_${t}" "read" "$t" "$r" "$ITERS" "$plist"
            echo "$KERNEL_TAG,read,nonemul,$t,$r,$ITERS,$R_OK,$R_FAIL,$R_HITS,$R_TOTAL,$R_RB_SUB,$R_RB_DROP,$R_RB_CONS,$R_OPT,$R_MEAN,$R_P50,$R_P95,$R_STATUS" >> "$out_csv"
            echo "[attribution] $KERNEL_TAG read/nonemul tier=$t r=$r ($R_STATUS): p50=${R_P50}ns p95=${R_P95}ns hits=$R_HITS rb=$R_RB_SUB/$R_RB_CONS drop=$R_RB_DROP"
        done

        # Case A2: read on callq single-trap site
        for t in kprobe_empty kprobe_array kprobe_cgroup_hash kprobe_ringbuf; do
            run_one_case "attr_rd_cq_${t}" "read" "$t" "$r" "$ITERS" "$rd_cq"
            echo "$KERNEL_TAG,read,callq,$t,$r,$ITERS,$R_OK,$R_FAIL,$R_HITS,$R_TOTAL,$R_RB_SUB,$R_RB_DROP,$R_RB_CONS,$R_OPT,$R_MEAN,$R_P50,$R_P95,$R_STATUS" >> "$out_csv"
            echo "[attribution] $KERNEL_TAG read/callq   tier=$t r=$r ($R_STATUS): p50=${R_P50}ns p95=${R_P95}ns hits=$R_HITS rb=$R_RB_SUB/$R_RB_CONS drop=$R_RB_DROP"
        done

        # Case B: openat on non-emulatable site
        for t in "${tiers[@]}"; do
            local plist="$op_ne"
            [ "$t" = "off" ] && plist="-"
            run_one_case "attr_op_ne_${t}" "openat" "$t" "$r" "$ITERS" "$plist"
            echo "$KERNEL_TAG,openat,nonemul,$t,$r,$ITERS,$R_OK,$R_FAIL,$R_HITS,$R_TOTAL,$R_RB_SUB,$R_RB_DROP,$R_RB_CONS,$R_OPT,$R_MEAN,$R_P50,$R_P95,$R_STATUS" >> "$out_csv"
            echo "[attribution] $KERNEL_TAG openat/nonemul tier=$t r=$r ($R_STATUS): p50=${R_P50}ns p95=${R_P95}ns hits=$R_HITS rb=$R_RB_SUB/$R_RB_CONS drop=$R_RB_DROP"
        done

        # Case C: openat on callq site
        for t in kprobe_empty kprobe_array kprobe_cgroup_hash kprobe_ringbuf; do
            run_one_case "attr_op_cq_${t}" "openat" "$t" "$r" "$ITERS" "$op_cq"
            echo "$KERNEL_TAG,openat,callq,$t,$r,$ITERS,$R_OK,$R_FAIL,$R_HITS,$R_TOTAL,$R_RB_SUB,$R_RB_DROP,$R_RB_CONS,$R_OPT,$R_MEAN,$R_P50,$R_P95,$R_STATUS" >> "$out_csv"
            echo "[attribution] $KERNEL_TAG openat/callq   tier=$t r=$r ($R_STATUS): p50=${R_P50}ns p95=${R_P95}ns hits=$R_HITS rb=$R_RB_SUB/$R_RB_CONS drop=$R_RB_DROP"
        done
    done
}

start_docker_in_guest

case "$EXP_MODE" in
    smoke)
        run_smoke
        ;;
    short-nonemul)
        run_short_nonemul
        ;;
    hook-spectrum)
        run_hook_spectrum
        ;;
    handler-attribution)
        run_handler_attribution
        ;;
    all)
        run_short_nonemul
        run_hook_spectrum
        run_handler_attribution
        ;;
    *)
        echo "Unknown mode: $EXP_MODE" >&2
        exit 2
        ;;
esac
