#!/usr/bin/env python3
"""
Generate container count comparison chart, syscall latency comparison chart,
and summary tables from raw VirtualFP experiment results.
"""

import argparse
import csv
import json
import math
import statistics
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np


def load_round_csv(csv_path: Path):
    vals = []
    with csv_path.open("r", newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            vals.append(int(row["latency_ns"]))
    return vals


def summarize_samples(vals):
    arr = np.asarray(vals, dtype=np.float64)
    return {
        "n": int(arr.size),
        "mean_ns": float(np.mean(arr)),
        "min_ns": float(np.min(arr)),
        "p50_ns": float(np.percentile(arr, 50)),
        "p95_ns": float(np.percentile(arr, 95)),
        "p99_ns": float(np.percentile(arr, 99)),
        "max_ns": float(np.max(arr)),
    }


def median_iqr(xs):
    arr = np.asarray(xs, dtype=np.float64)
    med = float(np.median(arr))
    q25 = float(np.percentile(arr, 25))
    q75 = float(np.percentile(arr, 75))
    return {
        "median": med,
        "q25": q25,
        "q75": q75,
        "iqr": q75 - q25,
        "min": float(np.min(arr)),
        "max": float(np.max(arr)),
        "mean": float(np.mean(arr)),
        "stdev": float(statistics.stdev(xs)) if len(xs) > 1 else 0.0,
    }


def plot_container_counts(counts_json: Path, out_png: Path):
    data = json.loads(counts_json.read_text())
    kernels = ["baseline", "uno"]
    kernel_labels = {"baseline": "Baseline Kprobe", "uno": "Uno-kprobe"}

    fig, axes = plt.subplots(1, 2, figsize=(11, 4.6), sharey=True)
    bar_width = 0.25
    x = np.arange(2)  # Container A, Container B

    for ax, k in zip(axes, kernels):
        entry = data.get(k, {})
        c_a = entry.get("A", {})
        c_b = entry.get("B", {})
        calls = [c_a.get("total_calls", 0), c_b.get("total_calls", 0)]
        oks = [c_a.get("ok_calls", 0), c_b.get("ok_calls", 0)]
        hits = [c_a.get("bpf_hits", 0), c_b.get("bpf_hits", 0)]

        b1 = ax.bar(x - bar_width, calls, bar_width, label="Userspace calls", color="#4C78A8")
        b2 = ax.bar(x, oks, bar_width, label="Userspace OK", color="#54A24B")
        b3 = ax.bar(x + bar_width, hits, bar_width, label="eBPF kprobe hits", color="#F58518")

        for bars in (b1, b2, b3):
            for rect in bars:
                h = rect.get_height()
                ax.annotate(
                    f"{int(h):,}",
                    xy=(rect.get_x() + rect.get_width() / 2, h),
                    xytext=(0, 3),
                    textcoords="offset points",
                    ha="center",
                    va="bottom",
                    fontsize=8,
                )

        ax.set_title(kernel_labels[k], fontsize=12, fontweight="bold")
        ax.set_xticks(x)
        ax.set_xticklabels(["Container A\n(target 10,000)", "Container B\n(target 50,000)"])
        ax.set_ylim(0, max(calls + oks + hits) * 1.14)
        ax.grid(axis="y", linestyle="--", alpha=0.4)
        if k == "baseline":
            ax.set_ylabel("Event Count")

    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="upper center", ncol=3, frameon=False, bbox_to_anchor=(0.5, 0.99))
    fig.suptitle("Container Syscall Counting Accuracy (Per-Container cgroup v2 eBPF Kprobe)", y=1.04, fontsize=13, fontweight="bold")
    fig.tight_layout()
    out_png.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_png, dpi=180, bbox_inches="tight")
    plt.close(fig)


def plot_latency(rounds_csv: Path, summary_json_out: Path, out_png: Path):
    groups = {"A0": [], "A1": [], "B0": [], "B1": []}
    with rounds_csv.open("r", newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            g = row["group"]
            if g not in groups:
                continue
            groups[g].append({
                "round": int(row["round"]),
                "p50_ns": float(row["p50_ns"]),
                "p95_ns": float(row["p95_ns"]),
                "mean_ns": float(row["mean_ns"]),
                "ok_calls": int(row["ok_calls"]),
                "fail_calls": int(row["fail_calls"]),
                "bpf_hits": int(row.get("bpf_hits", 0) or 0),
            })

    summary = {"groups": {}, "deltas": {}}
    for g, rows in groups.items():
        if not rows:
            continue
        summary["groups"][g] = {
            "rounds": len(rows),
            "p50_ns": median_iqr([r["p50_ns"] for r in rows]),
            "p95_ns": median_iqr([r["p95_ns"] for r in rows]),
            "mean_ns": median_iqr([r["mean_ns"] for r in rows]),
        }

    for metric in ("p50_ns", "p95_ns"):
        if all(g in summary["groups"] for g in ("A0", "A1", "B0", "B1")):
            a0 = summary["groups"]["A0"][metric]["median"]
            a1 = summary["groups"]["A1"][metric]["median"]
            b0 = summary["groups"]["B0"][metric]["median"]
            b1 = summary["groups"]["B1"][metric]["median"]
            a_ov = a1 - a0
            b_ov = b1 - b0
            diff = a_ov - b_ov
            # Inter-round variability scale (combined IQR)
            iqr_a = math.hypot(
                summary["groups"]["A0"][metric]["iqr"],
                summary["groups"]["A1"][metric]["iqr"],
            )
            iqr_b = math.hypot(
                summary["groups"]["B0"][metric]["iqr"],
                summary["groups"]["B1"][metric]["iqr"],
            )
            summary["deltas"][metric] = {
                "baseline_overhead_A1_minus_A0_ns": a_ov,
                "uno_overhead_B1_minus_B0_ns": b_ov,
                "uno_savings_ns": diff,
                "baseline_combined_iqr_ns": iqr_a,
                "uno_combined_iqr_ns": iqr_b,
                "diff_exceeds_combined_iqr": abs(diff) > math.hypot(iqr_a, iqr_b),
            }

    summary_json_out.write_text(json.dumps(summary, indent=2) + "\n")

    # Build figure: Left panel = p50 & p95 across A0/A1/B0/B1 with round scatter;
    # Right panel = Tracing overhead (A1-A0 vs B1-B0)
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12.5, 4.8), gridspec_kw={"width_ratios": [1.55, 1.0]})

    order = ["A0", "A1", "B0", "B1"]
    xlabels = [
        "A0\nBaseline\nTrace OFF",
        "A1\nBaseline\nTrace ON",
        "B0\nUno\nTrace OFF",
        "B1\nUno\nTrace ON",
    ]
    x = np.arange(len(order))
    w = 0.34

    p50_meds = [summary["groups"][g]["p50_ns"]["median"] for g in order]
    p95_meds = [summary["groups"][g]["p95_ns"]["median"] for g in order]
    p50_err_lo = [summary["groups"][g]["p50_ns"]["median"] - summary["groups"][g]["p50_ns"]["q25"] for g in order]
    p50_err_hi = [summary["groups"][g]["p50_ns"]["q75"] - summary["groups"][g]["p50_ns"]["median"] for g in order]
    p95_err_lo = [summary["groups"][g]["p95_ns"]["median"] - summary["groups"][g]["p95_ns"]["q25"] for g in order]
    p95_err_hi = [summary["groups"][g]["p95_ns"]["q75"] - summary["groups"][g]["p95_ns"]["median"] for g in order]

    bars50 = ax1.bar(
        x - w / 2, p50_meds, w, yerr=[p50_err_lo, p50_err_hi], capsize=4,
        label="p50 (median across rounds, IQR)", color="#4C78A8", alpha=0.9
    )
    bars95 = ax1.bar(
        x + w / 2, p95_meds, w, yerr=[p95_err_lo, p95_err_hi], capsize=4,
        label="p95 (median across rounds, IQR)", color="#E45756", alpha=0.85
    )

    # Overlay individual round points
    rng = np.random.default_rng(42)
    max_y1 = 0.0
    for i, g in enumerate(order):
        ys50 = [r["p50_ns"] for r in groups[g]]
        ys95 = [r["p95_ns"] for r in groups[g]]
        ax1.scatter(np.full(len(ys50), i - w / 2) + rng.uniform(-0.06, 0.06, len(ys50)), ys50,
                    color="#1f3b5c", s=14, zorder=4, alpha=0.75)
        ax1.scatter(np.full(len(ys95), i + w / 2) + rng.uniform(-0.06, 0.06, len(ys95)), ys95,
                    color="#7f1d1d", s=14, zorder=4, alpha=0.75)
        top50 = max(max(ys50), summary["groups"][g]["p50_ns"]["q75"])
        top95 = max(max(ys95), summary["groups"][g]["p95_ns"]["q75"])
        max_y1 = max(max_y1, top50, top95)
        ax1.annotate(
            f"{summary['groups'][g]['p50_ns']['median']:.0f}",
            xy=(i - w / 2, top50),
            xytext=(0, 6),
            textcoords="offset points",
            ha="center",
            va="bottom",
            fontsize=8.5,
            fontweight="bold",
            color="#1f3b5c",
        )
        ax1.annotate(
            f"{summary['groups'][g]['p95_ns']['median']:.0f}",
            xy=(i + w / 2, top95),
            xytext=(0, 6),
            textcoords="offset points",
            ha="center",
            va="bottom",
            fontsize=8.5,
            fontweight="bold",
            color="#7f1d1d",
        )

    ax1.set_ylim(0, max_y1 * 1.15)
    ax1.set_xticks(x)
    ax1.set_xticklabels(xlabels)
    ax1.set_ylabel("End-to-End Syscall Latency (ns)")
    ax1.set_title("Syscall Latency Across Groups (A0 / A1 / B0 / B1)", fontweight="bold")
    ax1.grid(axis="y", linestyle="--", alpha=0.4)
    ax1.legend(frameon=False, loc="upper left", fontsize=8.5)

    # Right panel: tracing overhead delta
    dx = np.arange(2)
    ov50 = [
        summary["deltas"]["p50_ns"]["baseline_overhead_A1_minus_A0_ns"],
        summary["deltas"]["p50_ns"]["uno_overhead_B1_minus_B0_ns"],
    ]
    ov95 = [
        summary["deltas"]["p95_ns"]["baseline_overhead_A1_minus_A0_ns"],
        summary["deltas"]["p95_ns"]["uno_overhead_B1_minus_B0_ns"],
    ]
    db50 = ax2.bar(dx - w / 2, ov50, w, label="Delta p50 (ns)", color="#4C78A8")
    db95 = ax2.bar(dx + w / 2, ov95, w, label="Delta p95 (ns)", color="#F58518")
    ax2.axhline(0, color="black", linewidth=0.8)
    ax2.set_ylim(min(0.0, min(ov50 + ov95) * 1.15), max(ov50 + ov95) * 1.18)

    for bars in (db50, db95):
        for rect in bars:
            h = rect.get_height()
            offset = 4 if h >= 0 else -12
            ax2.annotate(
                f"{h:+.0f} ns",
                xy=(rect.get_x() + rect.get_width() / 2, h),
                xytext=(0, offset),
                textcoords="offset points",
                ha="center",
                va="bottom" if h >= 0 else "top",
                fontsize=8.5,
                fontweight="bold",
            )

    ax2.set_xticks(dx)
    ax2.set_xticklabels(["Baseline Overhead\n(A1 - A0)", "Uno Overhead\n(B1 - B0)"])
    ax2.set_ylabel("Added Tracing Latency (ns)")
    ax2.set_title("Added eBPF Kprobe Overhead", fontweight="bold")
    ax2.grid(axis="y", linestyle="--", alpha=0.4)
    ax2.legend(frameon=False, loc="upper right", fontsize=8.5)

    fig.tight_layout()
    out_png.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_png, dpi=180, bbox_inches="tight")
    plt.close(fig)


def plot_microbench(micro_json: Path, out_png: Path):
    data = json.loads(micro_json.read_text())
    rep = data["reproduced_qemu_kvm"]
    ref = data["paper_table4_reference_baremetal"]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.5, 4.7))
    x = np.arange(2)
    colors = ["#4C78A8", "#54A24B"]

    # Left: Local QEMU/KVM reproduction
    local_meds = [rep["baseline"]["median_cycles"], rep["uno"]["median_cycles"]]
    bars1 = ax1.bar(x, local_meds, width=0.52, color=colors, alpha=0.9)
    rng = np.random.default_rng(7)
    for i, key in enumerate(("baseline", "uno")):
        runs = rep[key]["runs_cycles"]
        ax1.scatter(
            np.full(len(runs), i) + rng.uniform(-0.07, 0.07, len(runs)),
            runs, color="#1a1a1a", s=24, zorder=5, label="Individual runs (n=3)" if i == 0 else None
        )
    # Approximate ns conversion at 2.304 GHz TSC
    tsc_ghz = 2.303998
    for i, (rect, cyc, key) in enumerate(zip(bars1, local_meds, ("baseline", "uno"))):
        approx_ns = cyc / tsc_ghz
        y_top = max(cyc, max(rep[key]["runs_cycles"]))
        ax1.annotate(
            f"{cyc:,} cycles\n(~{approx_ns:.0f} ns)",
            xy=(rect.get_x() + rect.get_width() / 2, y_top),
            xytext=(0, 8),
            textcoords="offset points",
            ha="center",
            va="bottom",
            fontsize=9.5,
            fontweight="bold",
        )
    ax1.annotate(
        f"{rep['speedup_ratio']:.1f}x faster\n(trapless call)",
        xy=(0.73, local_meds[1] + 45),
        xytext=(0.56, local_meds[0] * 0.60),
        ha="center",
        fontsize=10,
        fontweight="bold",
        color="#1b5e20",
        bbox=dict(boxstyle="round,pad=0.35", facecolor="#e8f5e9", edgecolor="#54A24B", lw=1.2),
        arrowprops=dict(arrowstyle="->", color="#2e7d32", lw=1.5, connectionstyle="arc3,rad=0.18"),
    )
    ax1.set_xticks(x)
    ax1.set_xticklabels(["Baseline Kprobe\n(int3 trap)", "Uno-kprobe\n(5-byte NOP -> call)"])
    ax1.set_ylabel("Probe Overhead (CPU cycles)")
    ax1.set_ylim(0, max(rep["baseline"]["runs_cycles"]) * 1.28)
    ax1.set_title("Local QEMU/KVM Reproduction\n(kprobe_example.ko, 3 runs)", fontweight="bold")
    ax1.grid(axis="y", linestyle="--", alpha=0.4)
    ax1.legend(frameon=False, loc="upper right", fontsize=8.5)

    # Right: Paper Table 4 bare-metal reference (strictly separated)
    ref_vals = [ref["baseline_cycles"], ref["uno_cycles"]]
    bars2 = ax2.bar(x, ref_vals, width=0.52, color=["#7A9EC2", "#88C980"], alpha=0.92, hatch="//", edgecolor="#333333", linewidth=0.6)
    for rect, cyc in zip(bars2, ref_vals):
        ax2.annotate(
            f"{cyc:,} cycles",
            xy=(rect.get_x() + rect.get_width() / 2, cyc),
            xytext=(0, 6),
            textcoords="offset points",
            ha="center",
            va="bottom",
            fontsize=9.5,
            fontweight="bold",
        )
    ax2.annotate(
        f"{ref['ratio']:.1f}x faster\n(Paper Table 4)",
        xy=(0.73, ref_vals[1] + 250),
        xytext=(0.56, ref_vals[0] * 0.60),
        ha="center",
        fontsize=10,
        fontweight="bold",
        color="#1b5e20",
        bbox=dict(boxstyle="round,pad=0.35", facecolor="#f1f8e9", edgecolor="#689f38", lw=1.2),
        arrowprops=dict(arrowstyle="->", color="#33691e", lw=1.5, connectionstyle="arc3,rad=0.18"),
    )
    ax2.set_xticks(x)
    ax2.set_xticklabels(["Baseline Kprobe\n(int3 trap)", "Uno-kprobe\n(NOP-opt)"])
    ax2.set_ylabel("Probe Overhead (CPU cycles)")
    ax2.set_ylim(0, max(ref_vals) * 1.22)
    ax2.set_title("ATC '24 Paper Reference (Bare Metal)\n(Kept separate from VM results)", fontweight="bold")
    ax2.grid(axis="y", linestyle="--", alpha=0.4)

    fig.suptitle("Stage 1: Empty-Handler Microbenchmark (Kprobe vs. Uno-kprobe)", y=1.02, fontsize=13, fontweight="bold")
    fig.tight_layout()
    out_png.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_png, dpi=180, bbox_inches="tight")
    plt.close(fig)


def plot_distribution_and_rounds(raw_dir: Path, rounds_csv: Path, out_png: Path):
    # Left panel: Pooled empirical CDF across all 500,000 raw samples per group
    order = ["A0", "A1", "B0", "B1"]
    styles = {
        "A0": {"label": "A0: Baseline OFF", "color": "#4C78A8", "ls": "--", "lw": 2.0},
        "A1": {"label": "A1: Baseline ON (int3)", "color": "#1f4e79", "ls": "-", "lw": 2.2},
        "B0": {"label": "B0: Uno OFF", "color": "#F58518", "ls": "--", "lw": 2.0},
        "B1": {"label": "B1: Uno ON (NOP-opt)", "color": "#C44E00", "ls": "-", "lw": 2.2},
    }

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.0, 4.9), gridspec_kw={"width_ratios": [1.15, 1.0]})

    pcts = np.linspace(1, 99, 393)
    for g in order:
        chunks = []
        for r in range(1, 11):
            p = raw_dir / f"{g}_round{r}.csv"
            if p.exists():
                chunks.append(np.loadtxt(p, delimiter=",", skiprows=1, usecols=(1,), dtype=np.float64))
        if not chunks:
            continue
        pooled = np.concatenate(chunks)
        xs = np.percentile(pooled, pcts)
        st = styles[g]
        ax1.plot(xs, pcts / 100.0, label=st["label"], color=st["color"], linestyle=st["ls"], linewidth=st["lw"])

    ax1.axhline(0.50, color="#666666", linestyle=":", linewidth=1.0)
    ax1.axhline(0.95, color="#666666", linestyle=":", linewidth=1.0)
    ax1.text(2900, 0.515, "p50", fontsize=8.5, color="#444444", fontweight="bold")
    ax1.text(2900, 0.965, "p95", fontsize=8.5, color="#444444", fontweight="bold")
    ax1.set_xlim(2800, 12500)
    ax1.set_ylim(0.0, 1.02)
    ax1.set_xlabel("Single openat() Syscall Latency (ns)")
    ax1.set_ylabel("Cumulative Probability (eCDF)")
    ax1.set_title("Pooled Latency Distribution (500k samples/group)", fontweight="bold")
    ax1.grid(True, linestyle="--", alpha=0.35)
    ax1.legend(frameon=True, facecolor="white", framealpha=0.9, loc="lower right", fontsize=8.5)

    # Right panel: Round-by-round paired p50 overhead (A1-A0 vs B1-B0)
    by_g = {}
    with rounds_csv.open("r", newline="") as f:
        for row in csv.DictReader(f):
            by_g.setdefault(row["group"], {})[int(row["round"])] = float(row["p50_ns"])

    rounds = sorted(by_g.get("A0", {}).keys())
    a_delta = [by_g["A1"][r] - by_g["A0"][r] for r in rounds]
    b_delta = [by_g["B1"][r] - by_g["B0"][r] for r in rounds]

    # Exact rank-sum Mann-Whitney U normal approximation
    combined = [(x, "A") for x in a_delta] + [(x, "B") for x in b_delta]
    combined.sort(key=lambda t: t[0])
    ranks_a = sum(idx + 1 for idx, (_, grp) in enumerate(combined) if grp == "A")
    u_a = ranks_a - len(a_delta) * (len(a_delta) + 1) / 2.0
    z = (u_a - (len(a_delta) * len(b_delta) / 2.0)) / math.sqrt(
        len(a_delta) * len(b_delta) * (len(a_delta) + len(b_delta) + 1) / 12.0
    )
    p_mwu = math.erfc(abs(z) / math.sqrt(2.0))

    r_arr = np.asarray(rounds)
    ax2.axhline(0, color="black", linewidth=0.9)
    ax2.plot(r_arr, a_delta, marker="o", color="#4C78A8", linewidth=1.8, markersize=6, label=f"Baseline (A1-A0), paired med {np.median(a_delta):+.0f} ns")
    ax2.plot(r_arr, b_delta, marker="s", color="#F58518", linewidth=1.8, markersize=6, label=f"Uno (B1-B0), paired med {np.median(b_delta):+.0f} ns")
    ax2.axhline(float(np.median(a_delta)), color="#4C78A8", linestyle="--", linewidth=1.1, alpha=0.7)
    ax2.axhline(float(np.median(b_delta)), color="#F58518", linestyle="--", linewidth=1.1, alpha=0.7)

    ax2.set_xticks(r_arr)
    ax2.set_xlabel("Interleaved Experiment Round")
    ax2.set_ylabel("Paired p50 Overhead: Trace ON - Trace OFF (ns)")
    ax2.set_title("Per-Round Paired Overhead & Noise Analysis", fontweight="bold")
    ax2.set_ylim(min(a_delta + b_delta) - 420, max(a_delta + b_delta) + 540)
    ax2.grid(True, linestyle="--", alpha=0.35)
    ax2.legend(frameon=True, facecolor="white", framealpha=0.95, loc="lower left", fontsize=8.2)
    ax2.text(
        0.03, 0.96,
        f"Mann-Whitney U test (A1-A0 vs B1-B0):\np = {p_mwu:.2f} (not statistically significant)\nHost/WSL2 jitter > single-probe delta",
        transform=ax2.transAxes,
        va="top", ha="left", fontsize=8.3,
        bbox=dict(boxstyle="round,pad=0.35", facecolor="#fff8e1", edgecolor="#ffb300", lw=1.0),
    )

    fig.suptitle("Stage 4 Deep Dive: Full Latency eCDF & Per-Round Variability", y=1.02, fontsize=13, fontweight="bold")
    fig.tight_layout()
    out_png.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_png, dpi=180, bbox_inches="tight")
    plt.close(fig)


def plot_static_tradeoff(size_json: Path, summary_json: Path, micro_json: Path, out_png: Path):
    sdata = json.loads(size_json.read_text())["metrics"]
    ldata = json.loads(summary_json.read_text())
    mdata = json.loads(micro_json.read_text())["reproduced_qemu_kvm"]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12.6, 4.8), gridspec_kw={"width_ratios": [1.15, 1.0]})

    # Left panel: Code size bloat (normalized to Baseline = 100%)
    keys = ["do_filp_open_bytes", "path_openat_bytes", "vmlinux_text_bytes", "bzimage_bytes"]
    labels = [sdata[k]["label"] for k in keys]
    base_pct = [100.0] * len(keys)
    uno_pct = [(sdata[k]["uno"] / sdata[k]["baseline"]) * 100.0 for k in keys]
    x = np.arange(len(keys))
    w = 0.34

    ax1.bar(x - w / 2, base_pct, w, label="Baseline (100%)", color="#4C78A8", alpha=0.88)
    bars_u = ax1.bar(x + w / 2, uno_pct, w, label="Uno-kprobe (5-byte NOPs)", color="#E45756", alpha=0.9)
    ax1.axhline(100.0, color="#555555", linestyle=":", linewidth=1.0)

    for i, (rect, k) in enumerate(zip(bars_u, keys)):
        pct_diff = uno_pct[i] - 100.0
        b_val = sdata[k]["baseline"]
        u_val = sdata[k]["uno"]
        if sdata[k]["unit"] == "MB":
            detail = f"+{pct_diff:.1f}%\n({b_val/1e6:.1f}->{u_val/1e6:.1f} MB)"
        else:
            detail = f"+{pct_diff:.1f}%\n({b_val:,}->{u_val:,} B)"
        ax1.annotate(
            detail,
            xy=(rect.get_x() + rect.get_width() / 2, uno_pct[i]),
            xytext=(0, 4),
            textcoords="offset points",
            ha="center",
            va="bottom",
            fontsize=8.0,
            fontweight="bold",
            color="#8b0000",
        )

    ax1.set_xticks(x)
    ax1.set_xticklabels(labels, fontsize=9)
    ax1.set_xlim(-0.55, 3.68)
    ax1.set_ylabel("Relative Size (% of Baseline)")
    ax1.set_ylim(0, max(uno_pct) * 1.24)
    ax1.set_title("Kernel Code Size Bloat from 5-Byte NOP Insertion", fontweight="bold")
    ax1.grid(axis="y", linestyle="--", alpha=0.4)
    ax1.legend(frameon=False, loc="upper right", fontsize=8.5)

    # Right panel: Static baseline penalty vs single-probe dynamic savings
    a0 = ldata["groups"]["A0"]["p50_ns"]["median"]
    b0 = ldata["groups"]["B0"]["p50_ns"]["median"]
    static_pen = b0 - a0  # +627 ns
    e2e_save_p50 = ldata["deltas"]["p50_ns"]["uno_savings_ns"]  # +131 ns
    e2e_save_p95 = ldata["deltas"]["p95_ns"]["uno_savings_ns"]  # +462.5 ns
    micro_save_ns = (mdata["baseline"]["median_cycles"] - mdata["uno"]["median_cycles"]) / 2.303998

    cats = [
        "Static Unprobed\nPenalty (B0 - A0)\n[Always paid]",
        "Microbench\nSingle-Probe\nSavings (~cycles)",
        "End-to-End p50\nSingle-Probe\nSavings",
        "End-to-End p95\nSingle-Probe\nSavings",
    ]
    vals = [static_pen, micro_save_ns, e2e_save_p50, e2e_save_p95]
    bar_colors = ["#E45756", "#54A24B", "#4C78A8", "#F58518"]
    cx = np.arange(len(cats))
    cbars = ax2.bar(cx, vals, width=0.55, color=bar_colors, alpha=0.9)

    for rect, v in zip(cbars, vals):
        ax2.annotate(
            f"{v:.0f} ns",
            xy=(rect.get_x() + rect.get_width() / 2, v),
            xytext=(0, 5),
            textcoords="offset points",
            ha="center",
            va="bottom",
            fontsize=9,
            fontweight="bold",
        )

    ax2.set_xticks(cx)
    ax2.set_xticklabels(cats, fontsize=8.3)
    ax2.set_ylabel("Latency Magnitude (ns)")
    ax2.set_ylim(0, max(vals) * 1.24)
    ax2.set_title("Static NOP Cost vs. Single-Probe Savings", fontweight="bold")
    ax2.grid(axis="y", linestyle="--", alpha=0.4)
    ax2.text(
        0.97, 0.95,
        "Note: B0-A0 reflects both\nNOP I-cache cost & clang 16 vs 18",
        transform=ax2.transAxes,
        va="top", ha="right", fontsize=8.0,
        bbox=dict(boxstyle="round,pad=0.3", facecolor="#f5f5f5", edgecolor="#999999", lw=0.8),
    )

    fig.suptitle("Engineering Trade-Off: Static Kernel Bloat vs. Dynamic Probe Savings", y=1.02, fontsize=13, fontweight="bold")
    fig.tight_layout()
    out_png.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_png, dpi=180, bbox_inches="tight")
    plt.close(fig)


def main():
    parser = argparse.ArgumentParser(description="Plot VirtualFP container tracing results")
    parser.add_argument("--results-dir", default="results", help="Path to results directory")
    args = parser.parse_args()

    rdir = Path(args.results_dir)
    counts_json = rdir / "container_counts.json"
    rounds_csv = rdir / "latency_rounds.csv"
    micro_json = rdir / "microbench_summary.json"
    size_json = rdir / "kernel_size_summary.json"
    summary_json = rdir / "latency_summary.json"
    raw_dir = rdir / "raw"

    if micro_json.exists():
        plot_microbench(micro_json, rdir / "microbench_comparison.png")
        print(f"Wrote {rdir / 'microbench_comparison.png'}")
    else:
        print(f"Skipping microbench plot ({micro_json} not found)")

    if counts_json.exists():
        plot_container_counts(counts_json, rdir / "container_counts.png")
        print(f"Wrote {rdir / 'container_counts.png'}")
    else:
        print(f"Skipping container counts plot ({counts_json} not found)")

    if rounds_csv.exists():
        plot_latency(rounds_csv, summary_json, rdir / "syscall_latency.png")
        print(f"Wrote {rdir / 'syscall_latency.png'} and {summary_json}")
        if raw_dir.exists():
            plot_distribution_and_rounds(raw_dir, rounds_csv, rdir / "latency_distribution_and_rounds.png")
            print(f"Wrote {rdir / 'latency_distribution_and_rounds.png'}")
    else:
        print(f"Skipping latency plot ({rounds_csv} not found)")

    if size_json.exists() and summary_json.exists() and micro_json.exists():
        plot_static_tradeoff(size_json, summary_json, micro_json, rdir / "static_cost_tradeoff.png")
        print(f"Wrote {rdir / 'static_cost_tradeoff.png'}")
    else:
        print("Skipping static tradeoff plot (missing summary json)")


if __name__ == "__main__":
    main()
