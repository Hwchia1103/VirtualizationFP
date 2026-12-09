#!/usr/bin/env python3
"""
Generate analysis summary JSON and 3 publication-grade figures for the
VirtualFP Blindspot eBPF Experiments:
  1. nonemul_short_syscall_scaling.png : getpid, read, openat double-trap vs Uno NOP-opt scaling & crossover
  2. ebpf_hook_spectrum.png            : Full eBPF hook spectrum (raw_tp, tp, fentry, kprobe_entry, kprobe_multi, mid_callq, mid_nonemul)
  3. ebpf_handler_attribution.png      : Progressive handler cost attribution (empty -> array -> cgroup_hash -> ringbuf)
"""

import argparse
import csv
import json
from collections import defaultdict
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

COLOR_BASE = "#3B75AF"   # baseline-clang16 (unmodified clang-16)
COLOR_UNO = "#E67E22"    # uno (clang-16 + 5B NOP)
COLOR_CALLQ = "#2E9E6B"  # callq single-trap accent


def med_iqr(vals):
    arr = np.asarray(vals, dtype=np.float64)
    med = float(np.median(arr))
    q25 = float(np.percentile(arr, 25))
    q75 = float(np.percentile(arr, 75))
    return {
        "n": int(arr.size),
        "median": med,
        "q25": q25,
        "q75": q75,
        "iqr": q75 - q25,
        "min": float(np.min(arr)),
        "max": float(np.max(arr)),
        "mean": float(np.mean(arr)),
    }


def linear_slope(xs, ys):
    if len(xs) < 2:
        return 0.0
    m, _ = np.polyfit(np.asarray(xs, dtype=np.float64), np.asarray(ys, dtype=np.float64), 1)
    return float(m)


def plot_nonemul_scaling(csv_path: Path, out_png: Path):
    rows = list(csv.DictReader(csv_path.open()))
    grouped = defaultdict(list)
    ok_all = True
    for r in rows:
        if r["status"] != "OK":
            ok_all = False
        grouped[(r["kernel"], r["syscall"], int(r["num_probes"]))].append(float(r["p50_ns"]))

    syscalls = [
        ("getpid", [0, 1, 2], "getpid() (~200 ns)\n__task_pid_nr_ns shl (0xc1)"),
        ("read", [0, 1, 3, 5], "read / pread64() (~410 ns)\n0xf6/0xc1 non-emulatable path"),
        ("openat", [0, 1, 3, 5], "openat() (~4,100 ns)\n0xf6/0xf7/0xc1 non-emulatable path"),
    ]

    summary = {"all_ok": ok_all, "total_rows": len(rows), "syscalls": {}}

    fig, axes = plt.subplots(1, 3, figsize=(15.5, 5.0))
    for ax, (sc, ns_list, title) in zip(axes, syscalls):
        sc_sum = {}
        for k, label, color, marker in [
            ("baseline-clang16", "Baseline-clang16 (double-trap #BP+#DB)", COLOR_BASE, "o"),
            ("uno", "Uno-kprobe (5B NOP-opt)", COLOR_UNO, "s"),
        ]:
            meds, lo_err, hi_err = [], [], []
            k_dict = {}
            for n in ns_list:
                st = med_iqr(grouped[(k, sc, n)])
                k_dict[str(n)] = st
                meds.append(st["median"])
                lo_err.append(max(0.0, st["median"] - st["q25"]))
                hi_err.append(max(0.0, st["q75"] - st["median"]))
            slope = linear_slope(ns_list, meds)
            k_dict["slope_ns_per_probe"] = slope
            sc_sum[k] = k_dict

            ax.errorbar(
                ns_list, meds, yerr=[lo_err, hi_err],
                label=f"{label}\n(slope: +{slope:.0f} ns/probe)",
                color=color, marker=marker, linewidth=2.2, markersize=7, capsize=4,
            )
            for n, m in zip(ns_list, meds):
                other_k = "uno" if k == "baseline-clang16" else "baseline-clang16"
                other_m = med_iqr(grouped[(other_k, sc, n)])["median"]
                if m >= other_m:
                    offset_y = 9
                    va = "bottom"
                else:
                    offset_y = -11
                    va = "top"
                ax.annotate(
                    f"{m:,.0f}",
                    xy=(n, m),
                    xytext=(0, offset_y),
                    textcoords="offset points",
                    ha="center",
                    va=va,
                    fontsize=8.3,
                    fontweight="bold",
                    color=color,
                )

        # Compute crossover N* if slopes diverge
        b0 = sc_sum["baseline-clang16"]["0"]["median"]
        u0 = sc_sum["uno"]["0"]["median"]
        sb = sc_sum["baseline-clang16"]["slope_ns_per_probe"]
        su = sc_sum["uno"]["slope_ns_per_probe"]
        if sb > su and u0 > b0:
            n_star = (u0 - b0) / (sb - su)
            sc_sum["breakeven_probes"] = n_star
            if n_star <= max(ns_list) + 0.5:
                y_star = b0 + sb * n_star
                ax.axvline(n_star, color="#7F8C8D", linestyle=":", linewidth=1.3)
                ax.annotate(
                    f"Break-even\nN ≈ {n_star:.2f}",
                    xy=(n_star, y_star),
                    xytext=(8, -28),
                    textcoords="offset points",
                    fontsize=8.5,
                    color="#444444",
                    bbox=dict(boxstyle="round,pad=0.25", fc="#F8F9FA", ec="#BDC3C7"),
                )

        summary["syscalls"][sc] = sc_sum
        ax.set_title(title, fontsize=11, fontweight="bold")
        ax.set_xlabel("Number of Non-Emulatable eBPF Probes (N)", fontsize=9.5)
        ax.set_xticks(ns_list)
        ax.grid(True, linestyle="--", alpha=0.4)
        ymin, ymax = ax.get_ylim()
        span = ymax - ymin
        ax.set_ylim(max(0, ymin - 0.10 * span), ymax + 0.22 * span)
        ax.legend(loc="upper left", fontsize=8.0, framealpha=0.92)

    axes[0].set_ylabel("Container Syscall p50 Latency (ns)\n[5 rounds median ± IQR]", fontsize=10)
    fig.suptitle(
        "Short Syscalls & Non-Emulatable (Double-Trap #BP + #DB) Multi-Probe eBPF Scaling\n"
        "Same Compiler (clang-16): Baseline-clang16 (opt=0/N) vs. Uno-kprobe (opt=N/N [OPTIMIZED])",
        fontsize=12.5,
        fontweight="bold",
        y=0.99,
    )
    fig.tight_layout(rect=[0, 0, 1, 0.92])
    fig.savefig(out_png, dpi=180)
    plt.close(fig)
    return summary


def plot_hook_spectrum(csv_path: Path, out_png: Path):
    rows = list(csv.DictReader(csv_path.open()))
    grouped = defaultdict(list)
    ok_all = True
    for r in rows:
        if r["status"] != "OK":
            ok_all = False
        grouped[(r["kernel"], r["syscall"], r["hook"])].append(float(r["p50_ns"]))

    summary = {"all_ok": ok_all, "total_rows": len(rows), "syscalls": {}}

    configs = [
        (
            "read",
            [
                ("fentry", "fentry\n(BTF tramp)"),
                ("kprobe_entry", "kprobe+0\n(FTRACE)"),
                ("kprobe_multi", "kprobe.multi\n(fprobe)"),
                ("kprobe_mid_callq", "mid-func\ncallq (1-trap)"),
                ("kprobe_mid_nonemul", "mid-func\nnon-emul (2-trap)"),
            ],
            "A. Short Syscall: read / pread64() (~410 ns base)\nIncremental eBPF Overhead Δp50 over Unprobed OFF",
        ),
        (
            "openat",
            [
                ("raw_tp_openat", "raw_tp\n(sys_enter)"),
                ("tp_openat", "tracepoint\n(openat)"),
                ("fentry", "fentry\n(BTF tramp)"),
                ("kprobe_entry", "kprobe+0\n(FTRACE)"),
                ("kprobe_multi", "kprobe.multi\n(fprobe)"),
                ("kprobe_mid_callq", "mid-func\ncallq (1-trap)"),
                ("kprobe_mid_nonemul", "mid-func\nnon-emul (2-trap)"),
            ],
            "B. Container Workload: openat() (~4,100 ns base)\nIncremental eBPF Overhead Δp50 over Unprobed OFF",
        ),
    ]

    fig, axes = plt.subplots(1, 2, figsize=(15.2, 5.4), gridspec_kw={"width_ratios": [1.0, 1.3]})

    for ax, (sc, hook_list, title) in zip(axes, configs):
        sc_sum = {}
        off_med = {}
        for k in ["baseline-clang16", "uno"]:
            st_off = med_iqr(grouped[(k, sc, "off")])
            off_med[k] = st_off["median"]
            sc_sum[k] = {"off": st_off, "hooks": {}}

        x = np.arange(len(hook_list))
        w = 0.36
        base_deltas, uno_deltas = [], []
        for hk, _ in hook_list:
            sb = med_iqr(grouped[("baseline-clang16", sc, hk)])
            su = med_iqr(grouped[("uno", sc, hk)])
            db = sb["median"] - off_med["baseline-clang16"]
            du = su["median"] - off_med["uno"]
            sb["delta_over_off_ns"] = db
            su["delta_over_off_ns"] = du
            sc_sum["baseline-clang16"]["hooks"][hk] = sb
            sc_sum["uno"]["hooks"][hk] = su
            base_deltas.append(db)
            uno_deltas.append(du)

        b1 = ax.bar(x - w / 2, base_deltas, w, label="Baseline-clang16 (Δp50 vs. Baseline OFF)", color=COLOR_BASE)
        b2 = ax.bar(x + w / 2, uno_deltas, w, label="Uno-kprobe (Δp50 vs. Uno OFF)", color=COLOR_UNO)

        for bars, col in [(b1, COLOR_BASE), (b2, COLOR_UNO)]:
            for rect in bars:
                h = rect.get_height()
                va = "bottom" if h >= 0 else "top"
                dy = 3 if h >= 0 else -3
                ax.annotate(
                    f"{h:+.0f}",
                    xy=(rect.get_x() + rect.get_width() / 2, h),
                    xytext=(0, dy),
                    textcoords="offset points",
                    ha="center",
                    va=va,
                    fontsize=8.2,
                    fontweight="bold",
                    color=col,
                )

        # Divider between entry-only hooks and mid-function kprobes
        div_x = len(hook_list) - 2.5
        ax.axvline(div_x, color="#7F8C8D", linestyle="--", linewidth=1.2)
        ymax = max(base_deltas + uno_deltas + [100])
        ymin = min(base_deltas + uno_deltas + [0])
        ax.set_ylim(min(-25, ymin * 1.25), ymax * 1.36)
        ax.text(div_x - 0.12, ymax * 1.07, "← Entry / Static", ha="right", fontsize=8.5, color="#555555", style="italic")
        ax.text(div_x + 0.12, ymax * 1.07, "Mid-Function →", ha="left", fontsize=8.5, color="#555555", style="italic")

        ax.axhline(0, color="#333333", linewidth=0.8)
        ax.set_title(title, fontsize=10.8, fontweight="bold")
        ax.set_xticks(x)
        ax.set_xticklabels([lbl for _, lbl in hook_list], fontsize=8.5)
        ax.set_ylabel("Added eBPF Tracing Cost Δp50 (ns)", fontsize=9.5)
        ax.grid(axis="y", linestyle="--", alpha=0.4)
        ax.legend(loc="upper center", ncol=2, fontsize=8.0, framealpha=0.94)
        summary["syscalls"][sc] = sc_sum

    fig.suptitle(
        "Complete eBPF Hook Performance Spectrum (Identical Container cgroup v2 Counting Logic)\n"
        "Why Uno-kprobe? Bridging Mid-Function Instruction Probing Toward Entry-Only Hook Speed",
        fontsize=12.5,
        fontweight="bold",
        y=0.99,
    )
    fig.tight_layout(rect=[0, 0, 1, 0.92])
    fig.savefig(out_png, dpi=180)
    plt.close(fig)
    return summary


def plot_handler_attribution(csv_path: Path, out_png: Path):
    rows = list(csv.DictReader(csv_path.open()))
    grouped = defaultdict(list)
    rb_stats = defaultdict(lambda: {"sub": 0, "drop": 0, "cons": 0})
    ok_all = True
    for r in rows:
        if r["status"] != "OK":
            ok_all = False
        key = (r["kernel"], r["syscall"], r["probe_kind"], r["tier"])
        grouped[key].append(float(r["p50_ns"]))
        if r["tier"] == "kprobe_ringbuf":
            rb_stats[(r["kernel"], r["syscall"], r["probe_kind"])]["sub"] += int(r["rb_sub"])
            rb_stats[(r["kernel"], r["syscall"], r["probe_kind"])]["drop"] += int(r["rb_drop"])
            rb_stats[(r["kernel"], r["syscall"], r["probe_kind"])]["cons"] += int(r["rb_cons"])

    tiers = [
        ("kprobe_empty", "1. Empty\n(return 0)"),
        ("kprobe_array", "2. PerCPU\nArray++"),
        ("kprobe_cgroup_hash", "3. cgroup_id\n+ Hash"),
        ("kprobe_ringbuf", "4. pt_regs\n+ RingBuf"),
    ]

    summary = {"all_ok": ok_all, "total_rows": len(rows), "cases": {}}

    fig, axes = plt.subplots(1, 2, figsize=(15.0, 5.2))
    panels = [
        ("read", "A. Short Syscall: read / pread64() (~410 ns base)\nProgressive Cost Breakdown Δp50 over Unprobed OFF"),
        ("openat", "B. Container Workload: openat() (~4,100 ns base)\nProgressive Cost Breakdown Δp50 over Unprobed OFF"),
    ]

    series_defs = [
        ("baseline-clang16", "nonemul", "Baseline-clang16: non-emul (2-trap #BP+#DB)", COLOR_BASE),
        ("baseline-clang16", "callq", "Baseline-clang16: callq (1-trap emulated)", COLOR_CALLQ),
        ("uno", "nonemul", "Uno-kprobe: non-emul (5B NOP-opt)", COLOR_UNO),
        ("uno", "callq", "Uno-kprobe: callq (5B NOP-opt)", "#C0392B"),
    ]

    for ax, (sc, title) in zip(axes, panels):
        off_med = {}
        for k in ["baseline-clang16", "uno"]:
            off_med[k] = med_iqr(grouped[(k, sc, "nonemul", "off")])["median"]

        plot_tiers = tiers if sc == "read" else tiers[:3]
        x = np.arange(len(plot_tiers))
        w = 0.19
        sc_sum = {"off_median_ns": off_med, "series": {}}

        all_vals = []
        rb_note_lines = []
        for s_idx, (k, pkind, label, color) in enumerate(series_defs):
            deltas = []
            s_dict = {}
            for t_key, _ in tiers:
                st = med_iqr(grouped[(k, sc, pkind, t_key)])
                d = st["median"] - off_med[k]
                st["delta_over_off_ns"] = d
                s_dict[t_key] = st
                if sc == "read" or t_key != "kprobe_ringbuf":
                    deltas.append(d)
                    all_vals.append(d)
                else:
                    short_lbl = f"{'Base' if k == 'baseline-clang16' else 'Uno'} {pkind}"
                    rb_note_lines.append(f"  {short_lbl:<13}: +{d/1000:.1f} µs")
            if (k, sc, pkind) in rb_stats:
                s_dict["ringbuf_totals"] = rb_stats[(k, sc, pkind)]
            sc_sum["series"][f"{k}_{pkind}"] = s_dict

            pos = x + (s_idx - 1.5) * w
            bars = ax.bar(pos, deltas, w, label=label, color=color)
            for rect in bars:
                h = rect.get_height()
                ax.annotate(
                    f"{h:+.0f}",
                    xy=(rect.get_x() + rect.get_width() / 2, h),
                    xytext=(0, 3 if h >= 0 else -10),
                    textcoords="offset points",
                    ha="center",
                    va="bottom" if h >= 0 else "top",
                    fontsize=7.8,
                    fontweight="bold",
                    color=color,
                )

        summary["cases"][sc] = sc_sum
        ax.axhline(0, color="#333333", linewidth=0.8)
        ax.set_title(title, fontsize=10.8, fontweight="bold")
        ax.set_xticks(x)
        ax.set_xticklabels([lbl for _, lbl in plot_tiers], fontsize=9.0)
        ax.set_ylabel("Added Overhead Δp50 vs. Unprobed OFF (ns)", fontsize=9.5)
        ymax = max(all_vals + [100])
        ymin = min(all_vals + [0])
        ax.set_ylim(min(-20, ymin * 1.2), ymax * (1.58 if sc == "openat" else 1.38))
        ax.grid(axis="y", linestyle="--", alpha=0.4)
        ax.legend(loc="upper left", fontsize=7.8, framealpha=0.94)
        if sc == "openat" and rb_note_lines:
            note_txt = "Tier 4 RingBuf (off-scale, 0 drops):\n" + "\n".join(rb_note_lines) + "\n(5 µs gap triggers cross-vCPU epoll IPI)"
            ax.text(
                0.98, 0.97, note_txt,
                transform=ax.transAxes, ha="right", va="top",
                fontsize=7.6, family="monospace",
                bbox=dict(boxstyle="round,pad=0.35", fc="#FFF8E7", ec="#D4AC0D", alpha=0.95),
            )

    fig.suptitle(
        "Progressive eBPF Handler Cost Attribution: Trap Mechanism vs. BPF Map & RingBuf Work\n"
        "Isolating Pure Probe Trigger Cost (Empty) from Per-CPU Array, cgroup v2 Hash, and RingBuf Streaming",
        fontsize=12.3,
        fontweight="bold",
        y=0.99,
    )
    fig.tight_layout(rect=[0, 0, 1, 0.92])
    fig.savefig(out_png, dpi=180)
    plt.close(fig)
    return summary


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--results-dir", type=Path, default=Path("/work/results"))
    args = parser.parse_args()
    res = args.results_dir

    out_summary = {}
    ne_csv = res / "nonemul_scaling_rounds.csv"
    sp_csv = res / "hook_spectrum_rounds.csv"
    at_csv = res / "handler_attribution_rounds.csv"

    if ne_csv.exists():
        out_summary["nonemul_scaling"] = plot_nonemul_scaling(
            ne_csv, res / "nonemul_short_syscall_scaling.png"
        )
        print(f"[plot_blindspots] wrote {res / 'nonemul_short_syscall_scaling.png'}")

    if sp_csv.exists():
        out_summary["hook_spectrum"] = plot_hook_spectrum(
            sp_csv, res / "ebpf_hook_spectrum.png"
        )
        print(f"[plot_blindspots] wrote {res / 'ebpf_hook_spectrum.png'}")

    if at_csv.exists():
        out_summary["handler_attribution"] = plot_handler_attribution(
            at_csv, res / "ebpf_handler_attribution.png"
        )
        print(f"[plot_blindspots] wrote {res / 'ebpf_handler_attribution.png'}")

    sum_path = res / "blindspot_summary.json"
    sum_path.write_text(json.dumps(out_summary, indent=2) + "\n")
    print(f"[plot_blindspots] wrote {sum_path}")


if __name__ == "__main__":
    main()
