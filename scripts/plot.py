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


def main():
    parser = argparse.ArgumentParser(description="Plot VirtualFP container tracing results")
    parser.add_argument("--results-dir", default="results", help="Path to results directory")
    args = parser.parse_args()

    rdir = Path(args.results_dir)
    counts_json = rdir / "container_counts.json"
    rounds_csv = rdir / "latency_rounds.csv"

    if counts_json.exists():
        plot_container_counts(counts_json, rdir / "container_counts.png")
        print(f"Wrote {rdir / 'container_counts.png'}")
    else:
        print(f"Skipping container counts plot ({counts_json} not found)")

    if rounds_csv.exists():
        plot_latency(rounds_csv, rdir / "latency_summary.json", rdir / "syscall_latency.png")
        print(f"Wrote {rdir / 'syscall_latency.png'} and {rdir / 'latency_summary.json'}")
    else:
        print(f"Skipping latency plot ({rounds_csv} not found)")


if __name__ == "__main__":
    main()
