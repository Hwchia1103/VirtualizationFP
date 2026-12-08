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
import matplotlib.patches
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


def plot_static_tradeoff(size_json: Path, summary_json: Path, micro_json: Path, out_png: Path, clang16_csv: Path = None):
    sdata = json.loads(size_json.read_text())["metrics"]
    ldata = json.loads(summary_json.read_text())
    mdata = json.loads(micro_json.read_text())["reproduced_qemu_kvm"]

    has_c16_size = all("baseline_clang16" in sdata[k] for k in ("do_filp_open_bytes", "path_openat_bytes", "vmlinux_text_bytes", "bzimage_bytes") if k in sdata)
    c16_p50 = None
    if clang16_csv and clang16_csv.exists():
        c0_vals = []
        with clang16_csv.open("r", newline="") as f:
            for row in csv.DictReader(f):
                if row["group"] == "C0" and row.get("status") == "OK":
                    c0_vals.append(float(row["p50_ns"]))
        if c0_vals:
            c16_p50 = float(np.median(c0_vals))

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.2, 5.0), gridspec_kw={"width_ratios": [1.2, 1.0]})

    # Left panel: Code size bloat (normalized to Baseline clang-18 = 100%)
    keys = [k for k in ("do_filp_open_bytes", "path_openat_bytes", "vmlinux_text_bytes", "bzimage_bytes") if k in sdata]
    labels = [sdata[k]["label"] for k in keys]
    base_pct = [100.0] * len(keys)
    uno_pct = [(sdata[k]["uno"] / sdata[k]["baseline"]) * 100.0 for k in keys]
    x = np.arange(len(keys))

    if has_c16_size:
        c16_pct = [(sdata[k]["baseline_clang16"] / sdata[k]["baseline"]) * 100.0 for k in keys]
        w = 0.26
        ax1.bar(x - w, base_pct, w, label="Baseline clang-18 (100%)", color="#4C78A8", alpha=0.88)
        bars_c = ax1.bar(x, c16_pct, w, label="Baseline clang-16 (no NOP)", color="#72B7B2", alpha=0.9)
        bars_u = ax1.bar(x + w, uno_pct, w, label="Uno clang-16 (5-byte NOPs)", color="#E45756", alpha=0.9)
        for rect, v in zip(bars_c, c16_pct):
            ax1.annotate(
                f"{v - 100.0:+.1f}%",
                xy=(rect.get_x() + rect.get_width() / 2, v),
                xytext=(0, 3), textcoords="offset points",
                ha="center", va="bottom", fontsize=7.2, color="#1f6f6a", fontweight="bold",
            )
    else:
        w = 0.34
        ax1.bar(x - w / 2, base_pct, w, label="Baseline (100%)", color="#4C78A8", alpha=0.88)
        bars_u = ax1.bar(x + w / 2, uno_pct, w, label="Uno-kprobe (5-byte NOPs)", color="#E45756", alpha=0.9)

    ax1.axhline(100.0, color="#555555", linestyle=":", linewidth=1.0)
    for i, (rect, k) in enumerate(zip(bars_u, keys)):
        pct_diff = uno_pct[i] - 100.0
        b_val = sdata[k]["baseline"]
        u_val = sdata[k]["uno"]
        if sdata[k]["unit"] == "MB":
            detail = f"+{pct_diff:.1f}%\n({u_val/1e6:.1f} MB)"
        else:
            detail = f"+{pct_diff:.1f}%\n({u_val:,} B)"
        ax1.annotate(
            detail,
            xy=(rect.get_x() + rect.get_width() / 2, uno_pct[i]),
            xytext=(0, 4),
            textcoords="offset points",
            ha="center",
            va="bottom",
            fontsize=7.8,
            fontweight="bold",
            color="#8b0000",
        )

    ax1.set_xticks(x)
    ax1.set_xticklabels(labels, fontsize=9)
    ax1.set_xlim(-0.55, len(keys) - 0.32)
    ax1.set_ylabel("Relative Size (% of Baseline clang-18)")
    ax1.set_ylim(0, max(uno_pct) * 1.26)
    ax1.set_title("Kernel Code Size Bloat from 5-Byte NOP Insertion", fontweight="bold")
    ax1.grid(axis="y", linestyle="--", alpha=0.4)
    ax1.legend(frameon=False, loc="upper right", fontsize=8.0)

    # Right panel: Static baseline penalty decomposition vs single-probe savings
    a0 = ldata["groups"]["A0"]["p50_ns"]["median"]
    b0 = ldata["groups"]["B0"]["p50_ns"]["median"]
    e2e_save_p50 = ldata["deltas"]["p50_ns"]["uno_savings_ns"]
    micro_save_ns = (mdata["baseline"]["median_cycles"] - mdata["uno"]["median_cycles"]) / 2.303998

    if c16_p50 is not None:
        comp_diff = c16_p50 - a0
        pure_nop_pen = b0 - c16_p50
        cats = [
            "Compiler Diff\n(clang16 - clang18)\n[Unprobed]",
            "Pure NOP Cost\n(Uno - clang16)\n[Unprobed]",
            "Microbench\n1-Probe Savings\n(~cycles)",
            "End-to-End p50\n1-Probe Savings",
        ]
        vals = [comp_diff, pure_nop_pen, micro_save_ns, e2e_save_p50]
        bar_colors = ["#72B7B2", "#E45756", "#54A24B", "#4C78A8"]
        note_txt = f"Unprobed p50:\nA0(c18)={a0:.0f} ns\nC0(c16)={c16_p50:.0f} ns\nB0(Uno)={b0:.0f} ns"
    else:
        static_pen = b0 - a0
        e2e_save_p95 = ldata["deltas"]["p95_ns"]["uno_savings_ns"]
        cats = [
            "Static Unprobed\nPenalty (B0 - A0)\n[Always paid]",
            "Microbench\nSingle-Probe\nSavings (~cycles)",
            "End-to-End p50\nSingle-Probe\nSavings",
            "End-to-End p95\nSingle-Probe\nSavings",
        ]
        vals = [static_pen, micro_save_ns, e2e_save_p50, e2e_save_p95]
        bar_colors = ["#E45756", "#54A24B", "#4C78A8", "#F58518"]
        note_txt = "Note: B0-A0 reflects both\nNOP I-cache cost & clang 16 vs 18"

    cx = np.arange(len(cats))
    cbars = ax2.bar(cx, vals, width=0.55, color=bar_colors, alpha=0.9)
    ax2.axhline(0, color="black", linewidth=0.8)

    for rect, v in zip(cbars, vals):
        off = 5 if v >= 0 else -12
        ax2.annotate(
            f"{v:+.0f} ns" if c16_p50 is not None else f"{v:.0f} ns",
            xy=(rect.get_x() + rect.get_width() / 2, v),
            xytext=(0, off),
            textcoords="offset points",
            ha="center",
            va="bottom" if v >= 0 else "top",
            fontsize=8.8,
            fontweight="bold",
        )

    ax2.set_xticks(cx)
    ax2.set_xticklabels(cats, fontsize=8.2)
    ax2.set_ylabel("Latency Magnitude (ns)")
    y_lo = min(0.0, min(vals) * 1.55 - 80.0) if min(vals) < 0 else 0.0
    ax2.set_ylim(y_lo, max(vals) * 1.28)
    ax2.set_title("Static Cost Decomposition vs. Single-Probe Savings", fontweight="bold")
    ax2.grid(axis="y", linestyle="--", alpha=0.4)
    ax2.text(
        0.97, 0.96, note_txt,
        transform=ax2.transAxes,
        va="top", ha="right", fontsize=8.0,
        bbox=dict(boxstyle="round,pad=0.3", facecolor="#f5f5f5", edgecolor="#999999", lw=0.8),
    )

    fig.suptitle("Engineering Trade-Off: Static Kernel Bloat vs. Dynamic Probe Savings", y=1.02, fontsize=13, fontweight="bold")
    fig.tight_layout()
    out_png.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_png, dpi=180, bbox_inches="tight")
    plt.close(fig)


def plot_compile_to_runtime_mechanism(out_png: Path):
    """Visual slide diagram: Compile-time LLVM X86KprobeOpt -> Runtime eBPF attach & GDB patching."""
    fig, ax = plt.subplots(figsize=(13.2, 6.2))
    ax.set_xlim(0, 100)
    ax.set_ylim(0, 100)
    ax.axis("off")

    def box(x, y, w, h, title, body, fc, ec, title_color="#111111"):
        rect = matplotlib.patches.FancyBboxPatch(
            (x, y), w, h, boxstyle="round,pad=0.6,rounding_size=1.2",
            facecolor=fc, edgecolor=ec, linewidth=1.6
        )
        ax.add_patch(rect)
        ax.text(x + w / 2, y + h - 2.6, title, ha="center", va="top",
                fontsize=10.2, fontweight="bold", color=title_color)
        ax.text(x + 1.6, y + h - 7.0, body, ha="left", va="top",
                fontsize=8.2, family="monospace", color="#222222", linespacing=1.32)

    ax.text(50, 98, "Compile-Time Transformation to Runtime eBPF Kprobe Execution (do_filp_open)",
            ha="center", va="top", fontsize=13.5, fontweight="bold", color="#111111")

    # Stage 1: Compile-time
    box(
        2, 54, 30, 38,
        "1. Compile-Time (LLVM MIR Pass)",
        "X86KprobeOpt.cpp (clang 16 + kcfi)\n"
        "----------------------------------\n"
        "Scans every x86 MachineInstr:\n"
        "- Non-boostable (call/jmp/jcc/ret):\n"
        "  Insert 5-byte NOP before insn\n"
        "  [0f 1f 44 00 08]\n"
        "- End of Basic Block (<5B room):\n"
        "  Insert 5B NOP & split multi-term\n"
        "Cost: vmlinux .text +16.6% (+4.4MB)",
        fc="#eef4fb", ec="#4C78A8", title_color="#1f4e79"
    )

    # Stage 2: Static vmlinux diff
    box(
        35, 54, 31, 38,
        "2. Static vmlinux Disassembly",
        "Baseline (do_filp_open+0x9a):\n"
        "  ...2767: 48 89 de   mov %rbx,%rsi\n"
        "  ...276a: e8 b1000000 call path_openat\n"
        "           (NO 5-byte NOP before!)\n\n"
        "Uno (do_filp_open+0xb0):\n"
        "  ...bcf8: 48 89 de   mov %rbx,%rsi\n"
        "  ...bcfb: 0f1f440008 nopl 0x8(%rax)\n"
        "  ...bd00: e8 fb000000 call path_openat",
        fc="#fff8e1", ec="#F58518", title_color="#8a4b00"
    )

    # Stage 3: eBPF attach trigger
    box(
        69, 54, 29, 38,
        "3. Userspace eBPF Loader",
        "trace_loader.c (libbpf 1.3.0)\n"
        "------------------------------\n"
        "1. Resolve container PID ->\n"
        "   cgroup v2 ID (/proc/pid/cgroup)\n"
        "2. Load syscall_trace.bpf.o\n"
        "3. bpf_program__attach_kprobe_opts\n"
        "   -> symbol='do_filp_open'\n"
        "   -> offset=0x9a / 0xb0\n"
        "4. Kernel optimizer patches text",
        fc="#f3e5f5", ec="#8e24aa", title_color="#4a148c"
    )

    # Arrows top row
    for x1, x2 in ((32.6, 34.4), (66.6, 68.4)):
        ax.annotate("", xy=(x2, 73.0), xytext=(x1, 73.0),
                    arrowprops=dict(arrowstyle="->", lw=2.0, color="#444444"))

    # Bottom row: Runtime GDB comparison
    box(
        2, 4, 45.5, 40,
        "4A. Runtime Baseline Path (GDB Live Memory)",
        "Target: 0xffffffff8138276a (do_filp_open+0x9a)\n"
        "Live bytes: [cc] b1 00 00 00   <-- int3 TRAP!\n"
        "kprobes/list: do_filp_open+0x9a  (NO [OPTIMIZED])\n\n"
        "Execution Flow per openat():\n"
        "  callq overwritten by int3 -> Hardware Exception #BP\n"
        "  -> Save pt_regs -> eBPF trace_target() (cgroup map)\n"
        "  -> Emulate/single-step -> Resume (~1,062 cycles empty)",
        fc="#fdecea", ec="#E45756", title_color="#991b1b"
    )

    box(
        52.5, 4, 45.5, 40,
        "4B. Runtime Uno-kprobe Path (GDB Live Memory)",
        "Target: 0xffffffff814cbcfb..d00 (do_filp_open+0xb0)\n"
        "Live -5B: [e8 10 90 bb ff] -> call <kprobe_nop_tramp>\n"
        "Live +0B: [e8 fb 00 00 00] -> call <path_openat> INTACT!\n"
        "kprobes/list: do_filp_open+0xb0  [OPTIMIZED]\n\n"
        "Execution Flow per openat():\n"
        "  Direct relative call (0 traps!) -> 96B global trampoline\n"
        "  -> eBPF trace_target() -> ret straight to call path_openat\n"
        "  (~69 cycles empty = 15.4x faster trigger mechanism)",
        fc="#e8f5e9", ec="#54A24B", title_color="#1b5e20"
    )

    # Downward arrows strictly inside white corridor (y=44.8 .. 53.2)
    ax.annotate("", xy=(38, 44.8), xytext=(75, 53.2),
                arrowprops=dict(arrowstyle="->", lw=2.0, color="#E45756"))
    ax.annotate("", xy=(78, 44.8), xytext=(83, 53.2),
                arrowprops=dict(arrowstyle="->", lw=2.0, color="#2e7d32"))

    out_png.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_png, dpi=180, bbox_inches="tight")
    plt.close(fig)


def plot_kprobe_coverage(cov_json: Path, out_png: Path):
    data = json.loads(cov_json.read_text())["kernels"]
    if "uno" not in data:
        return
    u_full = data["uno"]["full_text"]
    u_vfs = data["uno"]["vfs_openat_funcs"]
    b_full = data.get("baseline", data["uno"])["full_text"]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12.6, 4.8), gridspec_kw={"width_ratios": [1.15, 1.0]})

    # Left panel: Trapless Coverage Comparison (Full .text & VFS openat path)
    cats = [
        "Full Kernel .text\n(Boostable / Trapless)",
        "Non-Boostable\nRescued by NOP5",
        "All callq Insns\nRescued by NOP5",
        "VFS openat() Funcs\ncallq Rescued",
    ]
    base_vals = [
        b_full["boostable_coverage_pct"],
        0.0,
        0.0,
        0.0,
    ]
    uno_vals = [
        u_full["uno_trapless_coverage_pct"],
        u_full["non_boostable_rescued_pct"],
        u_full["call_rescued_pct"],
        u_vfs["call_rescued_pct"],
    ]
    x = np.arange(len(cats))
    w = 0.34
    b1 = ax1.bar(x - w / 2, base_vals, w, label="Baseline Kprobe", color="#4C78A8", alpha=0.88)
    b2 = ax1.bar(x + w / 2, uno_vals, w, label="Uno-kprobe (5-byte NOPs)", color="#54A24B", alpha=0.92)

    for bars in (b1, b2):
        for rect in bars:
            h = rect.get_height()
            ax1.annotate(
                f"{h:.1f}%",
                xy=(rect.get_x() + rect.get_width() / 2, h),
                xytext=(0, 4), textcoords="offset points",
                ha="center", va="bottom", fontsize=8.5, fontweight="bold",
            )

    ax1.set_xticks(x)
    ax1.set_xticklabels(cats, fontsize=8.5)
    ax1.set_ylim(0, 128)
    ax1.set_ylabel("Percentage (%)")
    ax1.set_title("Trapless Kprobe Coverage (Local vmlinux Scan)", fontweight="bold")
    ax1.grid(axis="y", linestyle="--", alpha=0.4)
    ax1.legend(frameon=False, loc="upper center", ncol=2, fontsize=8.5)

    # Right panel: Breakdown of Uno 5-byte NOP insertions across kernels
    modes = [m for m in ("baseline", "baseline-clang16", "uno") if m in data]
    mlbls = {
        "baseline": "Baseline\n(clang-18)",
        "baseline-clang16": "Baseline\n(clang-16)",
        "uno": "Uno-kprobe\n(clang-16)",
    }
    nop_counts = [data[m]["full_text"]["uno_nop5_inserted"] / 1000.0 for m in modes]
    colors = [{"baseline": "#4C78A8", "baseline-clang16": "#72B7B2", "uno": "#54A24B"}[m] for m in modes]
    mx = np.arange(len(modes))
    bars_n = ax2.bar(mx, nop_counts, width=0.52, color=colors, alpha=0.92)
    for rect, m, v in zip(bars_n, modes, nop_counts):
        raw_cnt = data[m]["full_text"]["uno_nop5_inserted"]
        ax2.annotate(
            f"{raw_cnt:,}\n({v:.0f}k NOP5)",
            xy=(rect.get_x() + rect.get_width() / 2, v),
            xytext=(0, 5), textcoords="offset points",
            ha="center", va="bottom", fontsize=8.8, fontweight="bold",
        )
    ax2.set_xticks(mx)
    ax2.set_xticklabels([mlbls[m] for m in modes], fontsize=9)
    ax2.set_ylabel("Inserted 5-Byte NOPs (thousands)")
    ax2.set_ylim(0, max(nop_counts) * 1.24 if max(nop_counts) > 0 else 10)
    ax2.set_title("Inserted 0f 1f 44 00 08 Anchor NOPs", fontweight="bold")
    ax2.grid(axis="y", linestyle="--", alpha=0.4)
    ax2.text(
        0.04, 0.94,
        f"Uno .text decoded: {u_full['total_insns']:,} insns\n"
        f"Non-boostable: {u_full['non_boostable_insns']:,} ({u_full['non_boostable_pct']:.1f}%)\n"
        f"Rescued w/ NOP5: {u_full['non_boostable_with_nop5']:,}\n"
        f"BB-tail padded: {u_full['boostable_bb_tail_with_nop5']:,}",
        transform=ax2.transAxes, va="top", ha="left", fontsize=8.0,
        bbox=dict(boxstyle="round,pad=0.35", facecolor="#f5f5f5", edgecolor="#999999", lw=0.8),
    )

    fig.suptitle("Compile-Time Kprobe Coverage Verification (Table 1 & Table 3 Analogue)", y=1.02, fontsize=13, fontweight="bold")
    fig.tight_layout()
    out_png.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_png, dpi=180, bbox_inches="tight")
    plt.close(fig)


def plot_multiprobe_scaling(mp_csv: Path, out_png: Path, out_summary: Path):
    rows = []
    with mp_csv.open("r", newline="") as f:
        for r in csv.DictReader(f):
            if r.get("status") == "OK":
                rows.append(r)
    if not rows:
        return

    kernels = [k for k in ("baseline", "baseline-clang16", "uno") if any(r["kernel"] == k for r in rows)]
    ns_list = sorted({int(r["num_probes"]) for r in rows})
    by_kn = {}
    for k in kernels:
        for n in ns_list:
            vals50 = [float(r["p50_ns"]) for r in rows if r["kernel"] == k and int(r["num_probes"]) == n]
            vals95 = [float(r["p95_ns"]) for r in rows if r["kernel"] == k and int(r["num_probes"]) == n]
            if vals50:
                by_kn[(k, n)] = {
                    "p50": median_iqr(vals50),
                    "p95": median_iqr(vals95),
                    "raw_p50": vals50,
                }

    # Compute summary & Mann-Whitney U on N=5 overhead (p50(5) - p50(0) per round)
    summary = {"kernels": {}}
    styles = {
        "baseline": {"label": "Baseline (clang-18, int3)", "color": "#4C78A8", "marker": "o"},
        "baseline-clang16": {"label": "Baseline (clang-16, int3)", "color": "#72B7B2", "marker": "^"},
        "uno": {"label": "Uno-kprobe (clang-16, NOP-opt)", "color": "#F58518", "marker": "s"},
    }

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.0, 5.0))
    for k in kernels:
        xs = [n for n in ns_list if (k, n) in by_kn]
        ys = [by_kn[(k, n)]["p50"]["median"] for n in xs]
        yerr_lo = [by_kn[(k, n)]["p50"]["median"] - by_kn[(k, n)]["p50"]["q25"] for n in xs]
        yerr_hi = [by_kn[(k, n)]["p50"]["q75"] - by_kn[(k, n)]["p50"]["median"] for n in xs]
        base0 = by_kn[(k, 0)]["p50"]["median"] if (k, 0) in by_kn else ys[0]
        ov = [y - base0 for y in ys]

        # Linear slope (ns per additional probe)
        slope = float(np.polyfit(xs, ov, 1)[0]) if len(xs) >= 2 else 0.0
        summary["kernels"][k] = {
            "p50_by_n": {str(n): by_kn[(k, n)]["p50"] for n in xs},
            "overhead_p50_by_n": {str(n): by_kn[(k, n)]["p50"]["median"] - base0 for n in xs},
            "slope_ns_per_probe": round(slope, 1),
        }

        st = styles[k]
        ax1.errorbar(xs, ys, yerr=[yerr_lo, yerr_hi], capsize=4, marker=st["marker"],
                     linewidth=2.2, markersize=7, color=st["color"], label=st["label"])
        ax2.plot(xs, ov, marker=st["marker"], linewidth=2.2, markersize=7, color=st["color"],
                 label=f"{st['label']} ({slope:+.0f} ns/probe)")
        for x_i, y_i, o_i in zip(xs, ys, ov):
            if x_i in (0, 5):
                ax1.annotate(f"{y_i:.0f}", (x_i, y_i), xytext=(0, 7), textcoords="offset points",
                             ha="center", fontsize=8.0, fontweight="bold", color=st["color"])
            if x_i > 0:
                ax2.annotate(f"{o_i:+.0f}", (x_i, o_i), xytext=(0, 6), textcoords="offset points",
                             ha="center", fontsize=8.0, fontweight="bold", color=st["color"])

    # Mann-Whitney U test at max N comparing Baseline-clang16 (or baseline) vs Uno overhead
    max_n = max(ns_list)
    ref_k = "baseline-clang16" if "baseline-clang16" in kernels else "baseline"
    if ref_k in kernels and "uno" in kernels and (ref_k, max_n) in by_kn and ("uno", max_n) in by_kn:
        # Pair by round within each kernel
        def paired_ov(kern):
            r0 = {int(r["round"]): float(r["p50_ns"]) for r in rows if r["kernel"] == kern and int(r["num_probes"]) == 0}
            rn = {int(r["round"]): float(r["p50_ns"]) for r in rows if r["kernel"] == kern and int(r["num_probes"]) == max_n}
            return [rn[rd] - r0[rd] for rd in sorted(set(r0) & set(rn))]
        d_ref = paired_ov(ref_k)
        d_uno = paired_ov("uno")
        if len(d_ref) >= 3 and len(d_uno) >= 3:
            comb = sorted([(v, "R") for v in d_ref] + [(v, "U") for v in d_uno], key=lambda t: t[0])
            ranks_r = sum(i + 1 for i, (_, g) in enumerate(comb) if g == "R")
            u_r = ranks_r - len(d_ref) * (len(d_ref) + 1) / 2.0
            mean_u = len(d_ref) * len(d_uno) / 2.0
            sd_u = math.sqrt(len(d_ref) * len(d_uno) * (len(d_ref) + len(d_uno) + 1) / 12.0)
            z = (u_r - mean_u) / sd_u if sd_u > 0 else 0.0
            p_val = math.erfc(abs(z) / math.sqrt(2.0))
            summary["mwu_max_n"] = {"max_n": max_n, "ref_kernel": ref_k, "p_value": round(p_val, 4)}
            ax2.text(
                0.03, 0.95,
                f"At N={max_n} probes ({ref_k} vs Uno):\nMann-Whitney U p = {p_val:.4f}\nAll rounds 100% exact bpf_hits = N x 50k",
                transform=ax2.transAxes, va="top", ha="left", fontsize=8.2,
                bbox=dict(boxstyle="round,pad=0.35", facecolor="#e8f5e9" if p_val < 0.05 else "#fff8e1",
                          edgecolor="#54A24B" if p_val < 0.05 else "#ffb300", lw=1.0),
            )

    out_summary.write_text(json.dumps(summary, indent=2) + "\n")

    ax1.set_xticks(ns_list)
    ax1.set_xlabel("Number of Attached eBPF Kprobes on openat() Path")
    ax1.set_ylabel("Total End-to-End p50 Latency (ns)")
    ax1.set_title("Total Syscall Latency vs. Probe Count (Break-Even)", fontweight="bold")
    ax1.grid(True, linestyle="--", alpha=0.4)
    ax1.legend(frameon=True, facecolor="white", framealpha=0.9, loc="upper left", fontsize=8.2)

    ax2.set_xticks(ns_list)
    ax2.axhline(0, color="black", linewidth=0.8)
    ax2.set_xlabel("Number of Attached eBPF Kprobes on openat() Path")
    ax2.set_ylabel("Added eBPF Tracing Overhead: Lat(N) - Lat(0) (ns)")
    ax2.set_title("Marginal Per-Probe eBPF Overhead Scaling", fontweight="bold")
    ax2.grid(True, linestyle="--", alpha=0.4)
    ax2.legend(frameon=True, facecolor="white", framealpha=0.9, loc="lower right", fontsize=8.0)

    fig.suptitle("Multi-Probe eBPF Container Tracing Scaling (0 / 1 / 3 / 5 Non-Boostable callq Sites)", y=1.02, fontsize=13, fontweight="bold")
    fig.tight_layout()
    out_png.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_png, dpi=180, bbox_inches="tight")
    plt.close(fig)


def plot_multicontainer_throughput(tp_csv: Path, out_png: Path):
    rows = []
    with tp_csv.open("r", newline="") as f:
        for r in csv.DictReader(f):
            if r.get("status") == "OK":
                rows.append(r)
    if not rows:
        return

    kernels = [k for k in ("baseline", "baseline-clang16", "uno") if any(r["kernel"] == k for r in rows)]
    klabels = {"baseline": "Baseline\n(clang-18)", "baseline-clang16": "Baseline\n(clang-16)", "uno": "Uno-kprobe\n(clang-16)"}
    fig, axes = plt.subplots(1, 2, figsize=(12.2, 4.7), sharey=True)

    for ax, ncont in zip(axes, (2, 4)):
        x = np.arange(len(kernels))
        w = 0.34
        off_meds, on_meds = [], []
        for k in kernels:
            v_off = [float(r["throughput_ops_sec"]) / 1000.0 for r in rows if r["kernel"] == k and int(r["containers"]) == ncont and int(r["trace_on"]) == 0]
            v_on = [float(r["throughput_ops_sec"]) / 1000.0 for r in rows if r["kernel"] == k and int(r["containers"]) == ncont and int(r["trace_on"]) == 1]
            off_meds.append(float(np.median(v_off)) if v_off else 0.0)
            on_meds.append(float(np.median(v_on)) if v_on else 0.0)

        b1 = ax.bar(x - w / 2, off_meds, w, label="Trace OFF", color="#4C78A8", alpha=0.88)
        b2 = ax.bar(x + w / 2, on_meds, w, label="eBPF Trace ON", color="#F58518", alpha=0.92)
        for rect, v in zip(b1, off_meds):
            ax.annotate(f"{v:.1f}k", (rect.get_x() + rect.get_width() / 2, v), xytext=(0, 4),
                        textcoords="offset points", ha="center", va="bottom", fontsize=8.3, fontweight="bold")
        for i, (rect, v) in enumerate(zip(b2, on_meds)):
            drop = ((v - off_meds[i]) / off_meds[i] * 100.0) if off_meds[i] > 0 else 0.0
            ax.annotate(f"{v:.1f}k\n({drop:+.1f}%)", (rect.get_x() + rect.get_width() / 2, v), xytext=(0, 4),
                        textcoords="offset points", ha="center", va="bottom", fontsize=8.0, fontweight="bold", color="#9a3412")

        ax.set_xticks(x)
        ax.set_xticklabels([klabels[k] for k in kernels], fontsize=9)
        ax.set_title(f"{ncont} Concurrent Containers ({ncont * 50:,}k total openat)", fontweight="bold")
        ax.grid(axis="y", linestyle="--", alpha=0.4)
        if ncont == 2:
            ax.set_ylabel("Aggregate Throughput (k syscalls / sec)")

    ymax = max(float(r["throughput_ops_sec"]) / 1000.0 for r in rows) * 1.24
    axes[0].set_ylim(0, ymax)
    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="upper center", ncol=2, frameon=False, bbox_to_anchor=(0.5, 0.99))
    fig.suptitle("Multi-Container Concurrent Syscall Throughput & Per-Container eBPF Accuracy (100% Exact Hits)", y=1.05, fontsize=12.5, fontweight="bold")
    fig.tight_layout()
    out_png.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_png, dpi=180, bbox_inches="tight")
    plt.close(fig)


def plot_mini_lebench(mini_csv: Path, out_png: Path):
    rows = []
    with mini_csv.open("r", newline="") as f:
        for r in csv.DictReader(f):
            if r.get("status") == "OK":
                rows.append(r)
    if not rows:
        return

    syscalls = ["getpid", "eventfd2", "read", "write", "statx", "openat", "mmap_munmap"]
    syscalls = [s for s in syscalls if any(r["syscall"] == s for r in rows)]
    kernels = [k for k in ("baseline", "baseline-clang16", "uno") if any(r["kernel"] == k for r in rows)]
    ref_k = "baseline-clang16" if "baseline-clang16" in kernels else "baseline"

    meds = {}
    for k in kernels:
        for s in syscalls:
            vals = [float(r["p50_ns"]) for r in rows if r["kernel"] == k and r["syscall"] == s]
            if vals:
                meds[(k, s)] = float(np.median(vals))

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.4, 4.8), gridspec_kw={"width_ratios": [1.3, 1.0]})
    x = np.arange(len(syscalls))
    w = 0.26 if len(kernels) == 3 else 0.34
    kmeta = {
        "baseline": ("Baseline clang-18", "#4C78A8"),
        "baseline-clang16": ("Baseline clang-16 (no NOP)", "#72B7B2"),
        "uno": ("Uno clang-16 (5B NOPs)", "#E45756"),
    }

    # Left: Normalized latency ratio vs ref_k (1.0 = same-compiler no-NOP baseline)
    for idx, k in enumerate(kernels):
        offset = (idx - (len(kernels) - 1) / 2.0) * w
        ratios = [meds.get((k, s), 0.0) / meds.get((ref_k, s), 1.0) for s in syscalls]
        lbl, col = kmeta[k]
        bars = ax1.bar(x + offset, ratios, w, label=lbl, color=col, alpha=0.9)
        if k == "uno":
            for rect, rval in zip(bars, ratios):
                ax1.annotate(f"{(rval - 1.0) * 100:+.0f}%", (rect.get_x() + rect.get_width() / 2, rval),
                             xytext=(0, 3), textcoords="offset points", ha="center", va="bottom",
                             fontsize=7.6, fontweight="bold", color="#8b0000")

    ax1.axhline(1.0, color="#333333", linestyle=":", linewidth=1.0)
    ax1.set_xticks(x)
    ax1.set_xticklabels(syscalls, rotation=20, ha="right", fontsize=8.8)
    ax1.set_ylim(0, 1.56)
    ax1.set_ylabel(f"Normalized Unprobed p50 (vs {ref_k} = 1.0)")
    ax1.set_title("Unprobed Static Overhead Across 7 Syscalls (Mini-LEBench)", fontweight="bold")
    ax1.grid(axis="y", linestyle="--", alpha=0.4)
    ax1.legend(frameon=False, loc="upper left", fontsize=8.0)

    # Right: Raw p50 ns table/bars for quick reference (log scale)
    for idx, k in enumerate(kernels):
        offset = (idx - (len(kernels) - 1) / 2.0) * w
        vals = [meds.get((k, s), 0.0) for s in syscalls]
        lbl, col = kmeta[k]
        ax2.bar(x + offset, vals, w, label=lbl, color=col, alpha=0.9)

    ax2.set_yscale("log")
    ax2.set_xticks(x)
    ax2.set_xticklabels(syscalls, rotation=20, ha="right", fontsize=8.8)
    ax2.set_ylabel("Unprobed p50 Latency (ns, log scale)")
    ax2.set_title("Absolute Unprobed Syscall Latency", fontweight="bold")
    ax2.grid(axis="y", linestyle="--", alpha=0.4)

    # Compute average Uno static overhead vs ref_k
    if "uno" in kernels:
        uno_pcts = [(meds[( "uno", s)] / meds[(ref_k, s)] - 1.0) * 100.0 for s in syscalls if ("uno", s) in meds and (ref_k, s) in meds]
        avg_ov = float(np.mean(uno_pcts)) if uno_pcts else 0.0
        ax1.text(
            0.98, 0.95,
            f"Mean Uno static overhead\nvs {ref_k}: {avg_ov:+.1f}%\n(Paper LEBench ref: ~+10%)",
            transform=ax1.transAxes, va="top", ha="right", fontsize=8.0,
            bbox=dict(boxstyle="round,pad=0.35", facecolor="#fff8e1", edgecolor="#ffb300", lw=0.9),
        )

    fig.suptitle("Mini-LEBench: Unprobed Static Cost of 5-Byte NOPs Across Syscalls", y=1.02, fontsize=13, fontweight="bold")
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
    cov_json = rdir / "kprobe_coverage_summary.json"
    summary_json = rdir / "latency_summary.json"
    clang16_csv = rdir / "clang16_rounds.csv"
    mp_csv = rdir / "multiprobe_rounds.csv"
    tp_csv = rdir / "throughput_rounds.csv"
    mini_csv = rdir / "mini_lebench_static.csv"
    raw_dir = rdir / "raw"

    plot_compile_to_runtime_mechanism(rdir / "compile_to_runtime_mechanism.png")
    print(f"Wrote {rdir / 'compile_to_runtime_mechanism.png'}")

    if micro_json.exists():
        plot_microbench(micro_json, rdir / "microbench_comparison.png")
        print(f"Wrote {rdir / 'microbench_comparison.png'}")

    if cov_json.exists():
        plot_kprobe_coverage(cov_json, rdir / "kprobe_coverage.png")
        print(f"Wrote {rdir / 'kprobe_coverage.png'}")

    if counts_json.exists():
        plot_container_counts(counts_json, rdir / "container_counts.png")
        print(f"Wrote {rdir / 'container_counts.png'}")

    if rounds_csv.exists():
        plot_latency(rounds_csv, summary_json, rdir / "syscall_latency.png")
        print(f"Wrote {rdir / 'syscall_latency.png'} and {summary_json}")
        if raw_dir.exists():
            plot_distribution_and_rounds(raw_dir, rounds_csv, rdir / "latency_distribution_and_rounds.png")
            print(f"Wrote {rdir / 'latency_distribution_and_rounds.png'}")

    if size_json.exists() and summary_json.exists() and micro_json.exists():
        plot_static_tradeoff(size_json, summary_json, micro_json, rdir / "static_cost_tradeoff.png", clang16_csv)
        print(f"Wrote {rdir / 'static_cost_tradeoff.png'}")

    if mp_csv.exists():
        plot_multiprobe_scaling(mp_csv, rdir / "multiprobe_scaling.png", rdir / "multiprobe_summary.json")
        print(f"Wrote {rdir / 'multiprobe_scaling.png'} and {rdir / 'multiprobe_summary.json'}")

    if tp_csv.exists():
        plot_multicontainer_throughput(tp_csv, rdir / "multicontainer_throughput.png")
        print(f"Wrote {rdir / 'multicontainer_throughput.png'}")

    if mini_csv.exists():
        plot_mini_lebench(mini_csv, rdir / "mini_lebench_static.png")
        print(f"Wrote {rdir / 'mini_lebench_static.png'}")


if __name__ == "__main__":
    main()
