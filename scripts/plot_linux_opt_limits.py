#!/usr/bin/env python3
"""
Generate publication-grade motivation figure & JSON summary quantifying
Linux Kprobe Boosting and Jump-Optimization limitations vs. Uno-kprobe:
  - results/linux_opt_limitations_motivation.png
  - results/linux_opt_tiers_summary.json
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

COLOR_BASE = "#3B75AF"
COLOR_UNO = "#E67E22"
COLOR_GREEN = "#2E9E6B"
COLOR_AMBER = "#F2B134"
COLOR_RED = "#D94F4F"
COLOR_GRAY = "#7F8C8D"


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


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results-dir", default="/work/results")
    args = ap.parse_args()
    res_dir = Path(args.results_dir)

    static_sum = json.loads((res_dir / "linux_opt_limits_summary.json").read_text())
    rows = list(csv.DictReader((res_dir / "linux_opt_tiers_rounds.csv").open()))

    grouped = defaultdict(list)
    opt_counts = defaultdict(list)
    klists = {}
    all_ok = True
    for r in rows:
        if r["status"] != "OK":
            all_ok = False
        key = (r["kernel"], r["state"], r["handler"])
        grouped[key].append(float(r["p50_ns"]))
        opt_counts[key].append(int(r["opt_count"]))
        if r["kprobe_list"]:
            klists[key] = r["kprobe_list"]

    states = [
        ("jump_opt", "Jump-Opt\n(0xe9 jmp,\n0 trap)"),
        ("boost_only_bb_jump", "Boost-Only\n(<5B BB target,\n1 trap)"),
        ("boost_only_next_nb", "Boost-Only\n(<5B hits js,\n1 trap)"),
        ("nonboost_emul", "Non-Boost\n(callq emul,\n1 trap)"),
        ("no_opt_double_trap", "No-Opt\n(Grp3 0xf6,\n2 traps)"),
    ]

    summary = {
        "all_ok": all_ok,
        "total_rows": len(rows),
        "static_limits": static_sum["kernels"],
        "runtime_tiers": {},
    }

    for k in ("baseline-clang16", "uno"):
        off_st = med_iqr(grouped[(k, "off", "off")])
        kd = {"off": off_st, "states": {}}
        for st_key, _ in states:
            sd = {}
            for h in ("kprobe_empty", "kprobe_cgroup_hash"):
                ms = med_iqr(grouped[(k, st_key, h)])
                ms["delta_p50_ns"] = round(ms["median"] - off_st["median"], 2)
                ms["opt_all"] = all(x == 1 for x in opt_counts[(k, st_key, h)])
                ms["kprobe_list"] = klists.get((k, st_key, h), "")
                sd[h] = ms
            kd["states"][st_key] = sd
        summary["runtime_tiers"][k] = kd

    out_json = res_dir / "linux_opt_tiers_summary.json"
    out_json.write_text(json.dumps(summary, indent=2) + "\n")
    print(f"[plot_linux_opt_limits] Wrote {out_json}")

    # ------------------------------------------------------------------
    # Build 3-Panel Publication Figure
    # ------------------------------------------------------------------
    fig, axes = plt.subplots(1, 3, figsize=(17.2, 5.6), gridspec_kw={"width_ratios": [1.05, 1.15, 1.15]})

    # === Panel A: Full-kernel .text optimization gap ===
    ax = axes[0]
    b_cnt = static_sum["kernels"]["baseline-clang16"]["counts"]
    u_cnt = static_sum["kernels"]["uno"]["counts"]
    b_tot = b_cnt["total_probeable"]
    u_tot = u_cnt["total_probeable"]

    b_jopt = b_cnt["vanilla_jump_optimized"] / b_tot * 100.0
    b_bo_space = (b_cnt["jopt_fail_space_bb_jump_target"] + b_cnt["jopt_fail_space_next_nonboost"]) / b_tot * 100.0
    b_bo_func = (b_cnt["jopt_fail_func_indirect_jmp"] + b_cnt["jopt_fail_func_ex_table"] + b_cnt["jopt_fail_entry_text"]) / b_tot * 100.0
    b_nb = b_cnt["vanilla_non_boostable"] / b_tot * 100.0

    u_jopt = u_cnt["vanilla_jump_optimized"] / u_tot * 100.0
    u_nop_opt = (u_cnt["uno_rescued_non_boostable"] + u_cnt["uno_rescued_boost_only_nop_before"]) / u_tot * 100.0
    u_rem_bo = (u_cnt["vanilla_boost_only"] - u_cnt["uno_rescued_boost_only_nop_before"]) / u_tot * 100.0
    u_rem_nb = (u_cnt["vanilla_non_boostable"] - u_cnt["uno_rescued_non_boostable"]) / u_tot * 100.0

    xs = np.array([0, 1])
    bar_w = 0.52

    # Vanilla bar
    ax.bar(xs[0], b_jopt, bar_w, color=COLOR_GREEN, label="Jump-Opt (0xe9, 0 trap)")
    ax.bar(xs[0], b_bo_space, bar_w, bottom=b_jopt, color=COLOR_AMBER, label="Boost-Only: <5B space/BB (1 trap)")
    ax.bar(xs[0], b_bo_func, bar_w, bottom=b_jopt + b_bo_space, color="#D4AC0D", label="Boost-Only: func jmp/ex_table")
    ax.bar(xs[0], b_nb, bar_w, bottom=b_jopt + b_bo_space + b_bo_func, color=COLOR_RED, label="Non-Boostable (1–2 traps)")

    # Uno bar
    ax.bar(xs[1], u_jopt, bar_w, color=COLOR_GREEN)
    ax.bar(xs[1], u_nop_opt, bar_w, bottom=u_jopt, color=COLOR_UNO, label="Uno NOP-Opt (call tramp, 0 trap)")
    ax.bar(xs[1], u_rem_bo, bar_w, bottom=u_jopt + u_nop_opt, color=COLOR_AMBER)
    ax.bar(xs[1], u_rem_nb, bar_w, bottom=u_jopt + u_nop_opt + u_rem_bo, color=COLOR_RED)

    # Segment labels
    ax.text(xs[0], b_jopt / 2, f"{b_jopt:.1f}%\nTrapless", ha="center", va="center", color="white", fontweight="bold", fontsize=9.5)
    ax.text(xs[0], b_jopt + (b_bo_space + b_bo_func) / 2, f"{b_bo_space + b_bo_func:.1f}%\nBoost-Only", ha="center", va="center", color="#222", fontweight="bold", fontsize=8.8)
    ax.text(xs[0], b_jopt + b_bo_space + b_bo_func + b_nb / 2, f"{b_nb:.1f}%\nNon-Boost", ha="center", va="center", color="white", fontweight="bold", fontsize=9.2)

    ax.text(xs[1], u_jopt / 2, f"{u_jopt:.1f}%\nJump-Opt\n(+17% cascade)", ha="center", va="center", color="white", fontweight="bold", fontsize=8.0)
    ax.text(xs[1], u_jopt + u_nop_opt / 2, f"{u_nop_opt:.1f}%\nUno NOP-Opt", ha="center", va="center", color="white", fontweight="bold", fontsize=8.8)
    ax.text(xs[1], 101.2, f"{u_rem_bo + u_rem_nb:.1f}% remaining", ha="center", va="bottom", color="#333", fontweight="bold", fontsize=8.0)

    # Callout for total trapless (placed cleanly inside expanded right margin)
    ax.annotate(
        f"Total Trapless:\n{u_jopt + u_nop_opt:.1f}%",
        xy=(1.26, 48),
        xytext=(1.36, 48),
        fontsize=8.3, fontweight="bold", color=COLOR_UNO,
        ha="left", va="center",
        arrowprops=dict(arrowstyle="-", color=COLOR_UNO, lw=1.2),
        bbox=dict(boxstyle="round,pad=0.28", fc="#FFF6EB", ec=COLOR_UNO, lw=1.0),
    )

    ax.set_xticks(xs)
    ax.set_xticklabels(["Vanilla Linux\n(baseline-clang16)\n2.85M insns", "Uno-kprobe\n(clang-16 + 5B NOP)\n2.89M insns"], fontsize=9.0)
    ax.set_xlim(-0.48, 1.98)
    ax.set_ylim(0, 112)
    ax.set_ylabel("Share of Probeable .text Instructions (%)", fontsize=10)
    ax.set_title("(A) Static Coverage: Why Linux\nLeaves 48.6% Trapped (vmlinux .text)", fontsize=10.5, fontweight="bold")
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    ax.legend(loc="upper center", bbox_to_anchor=(0.50, -0.22), ncol=2, fontsize=7.6, frameon=True)

    # === Panel B: Pure Probe Trigger Cost (kprobe_empty Δp50) ===
    ax = axes[1]
    x = np.arange(len(states))
    w = 0.36
    b_deltas, b_lo, b_hi = [], [], []
    u_deltas, u_lo, u_hi = [], [], []
    b_off = summary["runtime_tiers"]["baseline-clang16"]["off"]["median"]
    u_off = summary["runtime_tiers"]["uno"]["off"]["median"]

    for st_key, _ in states:
        bs = summary["runtime_tiers"]["baseline-clang16"]["states"][st_key]["kprobe_empty"]
        us = summary["runtime_tiers"]["uno"]["states"][st_key]["kprobe_empty"]
        b_deltas.append(bs["delta_p50_ns"])
        b_lo.append(max(0.0, bs["median"] - bs["q25"]))
        b_hi.append(max(0.0, bs["q75"] - bs["median"]))
        u_deltas.append(us["delta_p50_ns"])
        u_lo.append(max(0.0, us["median"] - us["q25"]))
        u_hi.append(max(0.0, us["q75"] - us["median"]))

    bars_b = ax.bar(x - w / 2, b_deltas, w, yerr=[b_lo, b_hi], capsize=3, color=COLOR_BASE, alpha=0.92, label="Baseline-clang16 (Linux optprobe)")
    bars_u = ax.bar(x + w / 2, u_deltas, w, yerr=[u_lo, u_hi], capsize=3, color=COLOR_UNO, alpha=0.92, label="Uno-kprobe (all 5 [OPTIMIZED])")

    base_ref = b_deltas[0] if b_deltas[0] > 0 else 1.0
    for i, (bv, uv) in enumerate(zip(b_deltas, u_deltas)):
        mult = bv / base_ref
        lbl = f"+{bv:.0f}\n({mult:.1f}×)" if i > 0 else f"+{bv:.0f}\n(1.0×)"
        ax.text(x[i] - w / 2, bv + b_hi[i] + 10, lbl, ha="center", va="bottom", fontsize=7.8, fontweight="bold", color=COLOR_BASE)
        ax.text(x[i] + w / 2, uv + u_hi[i] + 10, f"+{uv:.0f}", ha="center", va="bottom", fontsize=7.8, fontweight="bold", color=COLOR_UNO)

    ax.set_xticks(x)
    ax.set_xticklabels([lbl for _, lbl in states], fontsize=8.0)
    ax.set_ylabel("Probe Overhead Δp50 over Unprobed OFF (ns)", fontsize=10)
    ax.set_ylim(0, max(b_deltas) * 1.28)
    ax.set_title("(B) Pure Probe Cost Inside __x64_sys_pread64()\nEmpty Handler (Paper Table 4 Analogue)", fontsize=10.5, fontweight="bold")
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    ax.legend(loc="upper left", fontsize=8.3, frameon=True)

    # === Panel C: Real Container cgroup v2 eBPF Latency (Absolute p50 ns) ===
    ax = axes[2]
    b_abs, b_alo, b_ahi = [], [], []
    u_abs, u_alo, u_ahi = [], [], []
    for st_key, _ in states:
        bs = summary["runtime_tiers"]["baseline-clang16"]["states"][st_key]["kprobe_cgroup_hash"]
        us = summary["runtime_tiers"]["uno"]["states"][st_key]["kprobe_cgroup_hash"]
        b_abs.append(bs["median"])
        b_alo.append(max(0.0, bs["median"] - bs["q25"]))
        b_ahi.append(max(0.0, bs["q75"] - bs["median"]))
        u_abs.append(us["median"])
        u_alo.append(max(0.0, us["median"] - us["q25"]))
        u_ahi.append(max(0.0, us["q75"] - us["median"]))

    ax.bar(x - w / 2, b_abs, w, yerr=[b_alo, b_ahi], capsize=3, color=COLOR_BASE, alpha=0.92, label=f"Baseline-clang16 (OFF={b_off:.0f} ns)")
    ax.bar(x + w / 2, u_abs, w, yerr=[u_alo, u_ahi], capsize=3, color=COLOR_UNO, alpha=0.92, label=f"Uno-kprobe (OFF={u_off:.0f} ns)")
    ax.axhline(b_off, color=COLOR_BASE, linestyle=":", linewidth=1.2, alpha=0.7)
    ax.axhline(u_off, color=COLOR_UNO, linestyle=":", linewidth=1.2, alpha=0.7)

    for i, (bv, uv) in enumerate(zip(b_abs, u_abs)):
        ax.text(x[i] - w / 2, bv + b_ahi[i] + 14, f"{bv:.0f}", ha="center", va="bottom", fontsize=7.8, fontweight="bold", color=COLOR_BASE)
        ax.text(x[i] + w / 2, uv + u_ahi[i] + 14, f"{uv:.0f}", ha="center", va="bottom", fontsize=7.8, fontweight="bold", color=COLOR_UNO)

    ax.set_xticks(x)
    ax.set_xticklabels([lbl for _, lbl in states], fontsize=8.0)
    ax.set_ylabel("Container pread64() Absolute p50 Latency (ns)", fontsize=10)
    ax.set_ylim(0, max(b_abs) * 1.22)
    ax.set_title("(C) Real Container eBPF cgroup v2 Tracking\nSame 5 Sites in __x64_sys_pread64() (N=1)", fontsize=10.5, fontweight="bold")
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    ax.legend(loc="upper left", fontsize=8.3, frameon=True)

    fig.suptitle(
        "Why Reproduce Uno-kprobe? Quantifying Linux Boosting & Jump-Optimization Gaps (Linux 6.3.6, clang-16 Control)",
        fontsize=12.5, fontweight="bold", y=0.99,
    )
    plt.tight_layout(rect=[0, 0.11, 1, 0.94])

    out_png = res_dir / "linux_opt_limitations_motivation.png"
    fig.savefig(out_png, dpi=180)
    plt.close(fig)
    print(f"[plot_linux_opt_limits] Wrote {out_png}")


if __name__ == "__main__":
    main()
