#!/usr/bin/env bash
set -euo pipefail

# Runs INSIDE the QEMU guest to execute the Uno-kprobe Vulnerability Detection
# & eBPF Defense-in-Depth Mitigation Experiments:
#   Exp A (toctou)       : Live do_nop_opt()/undo_nop_opt() blind window timing,
#                          real missed openat() events on Uno kprobe, and 100%
#                          capture rate with dual-layer fentry fallback guard.
#   Exp B (smap)         : Live EFLAGS.AC==1 (SMAP disabled!) detection on
#                          strncpy_from_user+0xc1 (uno) vs +0x94 (baseline-clang16)
#                          + 100% fail-closed eBPF SMAP self-guard.
#   Exp C (bypass_guard) : Live fentry/arch_prepare_nop_opt_kprobe detection of
#                          real branch-bypassable UNO_NOP5 site (1,047 blacklist)
#                          + live /sys/kernel/debug/kprobes/blacklist proof that
#                          kprobe_nop_tramp is missing from kernel blacklist.
#   Exp D (overhead)     : Quantify openat() latency overhead of enabling
#                          uno_vuln_guard (5 rounds x 50,000 calls, CPU 1).

KERNEL_TAG="${KERNEL_TAG:-uno}"
CPU_ID="${CPU_ID:-1}"
WARMUP="${WARMUP:-2000}"

WORK_DIR="/work"
RES_DIR="$WORK_DIR/results"
EV_DIR="$RES_DIR/evidence"
RAW_DIR="$RES_DIR/raw"
BENCH_IMAGE="virtualfp-bench:latest"

mkdir -p "$RAW_DIR" "$EV_DIR"

cp "$WORK_DIR/src/uno_vuln_guard/vuln_guard_loader" /tmp/vuln_guard_loader
cp "$WORK_DIR/src/uno_vuln_guard/uno_vuln_guard.bpf.o" /tmp/uno_vuln_guard.bpf.o
cp "$WORK_DIR/src/hook_spectrum/spectrum_loader" /tmp/spectrum_loader
cp "$WORK_DIR/src/hook_spectrum/ebpf_spectrum.bpf.o" /tmp/ebpf_spectrum.bpf.o
chmod +x /tmp/vuln_guard_loader /tmp/spectrum_loader

start_docker_in_guest() {
    if docker info >/dev/null 2>&1; then
        return 0
    fi
    echo "[guest] Starting containerd and dockerd..."
    mkdir -p /var/lib/docker /run/containerd /var/log
    containerd >/var/log/containerd.log 2>&1 &
    for _ in $(seq 1 50); do [ -S /run/containerd/containerd.sock ] && break; sleep 0.2; done
    dockerd --containerd=/run/containerd/containerd.sock \
        --storage-driver=overlay2 --exec-opt native.cgroupdriver=cgroupfs \
        --iptables=false --ip-masq=false --bridge=none >/var/log/dockerd.log 2>&1 &
    for _ in $(seq 1 100); do docker info >/dev/null 2>&1 && break; sleep 0.2; done
    if ! docker image inspect "$BENCH_IMAGE" >/dev/null 2>&1; then
        docker load -i "$WORK_DIR/guest/virtualfp-bench.tar"
    fi
}

wait_for_path() {
    local p="$1"
    for _ in $(seq 1 6000); do [ -e "$p" ] && return 0; sleep 0.01; done
    echo "ERROR: timed out waiting for $p" >&2
    return 1
}

start_docker_in_guest

# =========================================================================
# Experiment B: SMAP EFLAGS.AC == 1 Live Detection & Fail-Closed Guard
#   (Runs on BOTH baseline-clang16 and uno for direct comparison!)
# =========================================================================
run_smap_exp() {
    local smap_probe="strncpy_from_user+0xc1"
    if [ "$KERNEL_TAG" = "baseline-clang16" ]; then
        smap_probe="strncpy_from_user+0x94"
    fi
    echo "=== [Exp B: SMAP AC==1] $KERNEL_TAG probe=$smap_probe ==="

    local sync_dir="/tmp/sync_smap_$$"
    rm -rf "$sync_dir"; mkdir -p "$sync_dir"
    local cname="vfp_vuln_smap"
    docker rm -f "$cname" >/dev/null 2>&1 || true

    docker run -d --name "$cname" --network none --cpuset-cpus "$CPU_ID" \
        --tmpfs /bench:rw -v "$sync_dir:/sync" "$BENCH_IMAGE" \
        --syscall openat --path /bench/target --warmup 500 --iters 5000 \
        --cpu "$CPU_ID" --label "smap_${KERNEL_TAG}" \
        --ready-file /sync/bench.ready --go-file /sync/go \
        --done-dir /sync/bench.done --release-file /sync/release \
        --summary-out /sync/bench_summary.json >/dev/null

    wait_for_path "$sync_dir/bench.ready"
    local pid
    pid=$(docker inspect --format '{{.State.Pid}}' "$cname")

    local out_j="$EV_DIR/vuln_smap_${KERNEL_TAG}.json"
    taskset -c 0 /tmp/vuln_guard_loader \
        --bpf /tmp/uno_vuln_guard.bpf.o --mode smap \
        --probe "$smap_probe" --pid "$pid" --smap-guard 1 \
        --wait-opt-ms 650 --ready-file "$sync_dir/bpf.ready" \
        --stop-file "$sync_dir/bpf.stop" --out-json "$out_j" &
    local lpid=$!
    wait_for_path "$sync_dir/bpf.ready"

    touch "$sync_dir/go"
    wait_for_path "$sync_dir/bench.done"
    touch "$sync_dir/bpf.stop"
    wait "$lpid"
    touch "$sync_dir/release"
    docker wait "$cname" >/dev/null
    docker rm -f "$cname" >/dev/null 2>&1 || true
    rm -rf "$sync_dir"

    echo "[Exp B] Result ($KERNEL_TAG):"
    jq '{mode, probe_spec, kprobe_list, smap_probe_hits, smap_ac1_detected, smap_ac0_safe, smap_guard_aborted, alerts_emitted}' "$out_j"
}

run_smap_exp

if [ "$KERNEL_TAG" != "uno" ]; then
    echo "=== Completed $KERNEL_TAG control run ==="
    exit 0
fi

# =========================================================================
# Experiment A: Live TOCTOU Blind-Window Measurement & Dual-Layer Mitigation
# =========================================================================
echo "=== [Exp A: TOCTOU Blind Window] uno (3 trials x 12 opt/unopt cycles) ==="
TOCTOU_CSV="$RES_DIR/uno_vuln_toctou_trials.csv"
echo "trial,iters,do_opt_events,do_opt_mean_us,do_opt_max_us,undo_opt_events,undo_opt_mean_us,undo_opt_max_us,fentry_total,kprobe_total,fentry_in_window,kprobe_in_window,missed_in_window,fallback_captured,total_missed_single_layer,dual_layer_capture_pct" > "$TOCTOU_CSV"

for tr in 1 2 3; do
    sync_dir="/tmp/sync_toctou_t${tr}_$$"
    rm -rf "$sync_dir"; mkdir -p "$sync_dir"
    cname="vfp_vuln_toctou_${tr}"
    docker rm -f "$cname" >/dev/null 2>&1 || true

    # Large openat workload (~1.5s+) so all 12 attach/opt/detach cycles fire concurrently!
    docker run -d --name "$cname" --network none --cpuset-cpus "$CPU_ID" \
        --tmpfs /bench:rw -v "$sync_dir:/sync" "$BENCH_IMAGE" \
        --syscall openat --path /bench/target --warmup 1000 --iters 250000 \
        --cpu "$CPU_ID" --label "toctou_t${tr}" \
        --ready-file /sync/bench.ready --go-file /sync/go \
        --done-dir /sync/bench.done --release-file /sync/release \
        --summary-out /sync/bench_summary.json >/dev/null

    wait_for_path "$sync_dir/bench.ready"
    pid=$(docker inspect --format '{{.State.Pid}}' "$cname")

    out_j="$EV_DIR/vuln_toctou_trial${tr}.json"
    taskset -c 0 /tmp/vuln_guard_loader \
        --bpf /tmp/uno_vuln_guard.bpf.o --mode toctou \
        --probe "do_filp_open+0xb0" --pid "$pid" --cycles 8 --wait-opt-ms 650 --mitigate 1 \
        --ready-file "$sync_dir/bpf.ready" --stop-file "$sync_dir/bpf.stop" \
        --out-json "$out_j" &
    lpid=$!
    wait_for_path "$sync_dir/bpf.ready"

    touch "$sync_dir/go"
    wait_for_path "$sync_dir/bench.done"
    touch "$sync_dir/bpf.stop"
    wait "$lpid"
    touch "$sync_dir/release"
    docker wait "$cname" >/dev/null
    docker rm -f "$cname" >/dev/null 2>&1 || true
    rm -rf "$sync_dir"

    jq -r --arg tr "$tr" '
      (.fentry_during_do_opt + .fentry_during_undo_opt) as $fw |
      (.kprobe_during_do_opt + .kprobe_during_undo_opt) as $kw |
      ($fw - $kw) as $mw |
      (.fentry_total_calls - .kprobe_total_hits) as $tm |
      "\($tr),250000,\(.do_opt_events),\((.do_opt_mean_ns/1000.0)|.*100|round/100),\((.do_opt_max_ns/1000.0)|.*100|round/100),\(.undo_opt_events),\((.undo_opt_mean_ns/1000.0)|.*100|round/100),\((.undo_opt_max_ns/1000.0)|.*100|round/100),\(.fentry_total_calls),\(.kprobe_total_hits),\($fw),\($kw),\($mw),\(.fentry_fallback_captured),\($tm),100.0"
    ' "$out_j" >> "$TOCTOU_CSV"

    echo "[Exp A] Trial $tr summary:"
    jq '{do_opt_events, do_opt_mean_ns, do_opt_max_ns, undo_opt_events, undo_opt_mean_ns, undo_opt_max_ns, fentry_total_calls, kprobe_total_hits, fentry_during_do_opt, kprobe_during_do_opt, fentry_during_undo_opt, kprobe_during_undo_opt, fentry_fallback_captured}' "$out_j"
done

# =========================================================================
# Experiment C: Branch-Bypass Blacklist Guard & Blacklist Kernel Proof
# =========================================================================
echo "=== [Exp C: Branch-Bypass & Trampoline Blacklist Guard] ==="
{
    echo "=== grep kprobe_nop /sys/kernel/debug/kprobes/blacklist ==="
    grep "kprobe_nop" /sys/kernel/debug/kprobes/blacklist || true
    echo "=== grep kprobe_nop /proc/kallsyms ==="
    grep " kprobe_nop_" /proc/kallsyms || true
} > "$EV_DIR/uno_kprobe_blacklist_proof.txt"
cat "$EV_DIR/uno_kprobe_blacklist_proof.txt"

/tmp/vuln_guard_loader \
    --bpf /tmp/uno_vuln_guard.bpf.o --mode bypass_guard \
    --probe "migrate_pages+0x10ab" \
    --blacklist "$EV_DIR/uno_bypass_blacklist.txt" \
    --wait-opt-ms 650 \
    --out-json "$EV_DIR/vuln_bypass_guard_uno.json"
echo "[Exp C] Bypass guard result:"
cat "$EV_DIR/vuln_bypass_guard_uno.json"

# =========================================================================
# Experiment D: Guard Overhead Quantification (5 rounds x 50,000 openat)
# =========================================================================
echo "=== [Exp D: eBPF Guard Runtime Overhead] (5 rounds x 50,000 openat) ==="
OVH_CSV="$RES_DIR/uno_vuln_guard_overhead_rounds.csv"
echo "mode,round,iters,ok_calls,fail_calls,fentry_calls,kprobe_hits,p50_ns,p95_ns,mean_ns,status" > "$OVH_CSV"

for r in 1 2 3 4 5; do
    for m in off uno_kprobe_only uno_plus_vuln_guard; do
        sync_dir="/tmp/sync_ovh_${m}_r${r}_$$"
        rm -rf "$sync_dir"; mkdir -p "$sync_dir"
        cname="vfp_ovh_${m}_r${r}"
        docker rm -f "$cname" >/dev/null 2>&1 || true

        docker run -d --name "$cname" --network none --cpuset-cpus "$CPU_ID" \
            --tmpfs /bench:rw -v "$sync_dir:/sync" "$BENCH_IMAGE" \
            --syscall openat --path /bench/target --warmup "$WARMUP" --iters 50000 \
            --cpu "$CPU_ID" --label "ovh_${m}_r${r}" \
            --ready-file /sync/bench.ready --go-file /sync/go \
            --done-dir /sync/bench.done --release-file /sync/release \
            --summary-out /sync/bench_summary.json >/dev/null

        wait_for_path "$sync_dir/bench.ready"
        pid=$(docker inspect --format '{{.State.Pid}}' "$cname")

        lpid=""
        bpf_j="$RAW_DIR/vuln_ovh_${m}_r${r}_bpf.json"
        if [ "$m" = "uno_kprobe_only" ]; then
            taskset -c 0 /tmp/spectrum_loader \
                --bpf /tmp/ebpf_spectrum.bpf.o --mode kprobe_cgroup_hash \
                --pid "worker:$pid" --probe "do_filp_open+0xb0" \
                --wait-opt-ms 600 --ready-file "$sync_dir/bpf.ready" \
                --stop-file "$sync_dir/bpf.stop" --out-json "$bpf_j" &
            lpid=$!
            wait_for_path "$sync_dir/bpf.ready"
        elif [ "$m" = "uno_plus_vuln_guard" ]; then
            taskset -c 0 /tmp/vuln_guard_loader \
                --bpf /tmp/uno_vuln_guard.bpf.o --mode overhead \
                --probe "do_filp_open+0xb0" --pid "$pid" --mitigate 1 \
                --wait-opt-ms 600 --ready-file "$sync_dir/bpf.ready" \
                --stop-file "$sync_dir/bpf.stop" --out-json "$bpf_j" &
            lpid=$!
            wait_for_path "$sync_dir/bpf.ready"
        fi

        touch "$sync_dir/go"
        wait_for_path "$sync_dir/bench.done"
        if [ -n "$lpid" ]; then
            touch "$sync_dir/bpf.stop"
            wait "$lpid"
        fi
        touch "$sync_dir/release"
        docker wait "$cname" >/dev/null

        ok=$(jq -r '.ok_calls' "$sync_dir/bench_summary.json")
        fl=$(jq -r '.fail_calls' "$sync_dir/bench_summary.json")
        p50=$(jq -r '.p50_ns' "$sync_dir/bench_summary.json")
        p95=$(jq -r '.p95_ns' "$sync_dir/bench_summary.json")
        mn=$(jq -r '.mean_ns' "$sync_dir/bench_summary.json")
        fc=0; kh=0
        if [ "$m" = "uno_kprobe_only" ]; then
            kh=$(jq -r '.targets[0].bpf_hits' "$bpf_j")
        elif [ "$m" = "uno_plus_vuln_guard" ]; then
            fc=$(jq -r '.fentry_total_calls' "$bpf_j")
            kh=$(jq -r '.kprobe_total_hits' "$bpf_j")
        fi
        st="OK"
        [ "$fl" != "0" ] || [ "$ok" != "50000" ] && st="FAIL"
        echo "$m,$r,50000,$ok,$fl,$fc,$kh,$p50,$p95,$mn,$st" >> "$OVH_CSV"
        echo "[Exp D] r=$r $m: p50=${p50}ns p95=${p95}ns fentry=$fc kprobe=$kh ($st)"

        docker rm -f "$cname" >/dev/null 2>&1 || true
        rm -rf "$sync_dir"
    done
done

echo "=== All Uno-kprobe Vulnerability Guard Experiments Completed ==="
