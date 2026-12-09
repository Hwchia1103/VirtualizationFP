#!/usr/bin/env python3
"""
Generate summary JSON and 2 publication-grade figures for Items 3 & 4:
  1. runtime_security_tetragon.png : Mini-Tetragon 0/6/12/20-rule scaling + Attack/cgroup_bpf enforcement matrix
  2. pmu_static_cost_diagnosis.png : Hardware vPMU (bpf_perf_event_read_value) diagnosis of Uno's static cost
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
COLOR_OK = "#2E9E6B"
COLOR_ALERT = "#C0392B"


def med_iqr(vals):
    arr = np.asarray(vals, dtype=np.float64)
    return {
        "n": int(arr.size),
        "median": float(np.median(arr)),
        "q25": float(np.percentile(arr, 25)),
        "q75": float(np.percentile(arr, 75)),
        "iqr": float(np.percentile(arr, 75) - np.percentile(arr, 25)),
        "mean": float(np.mean(arr)),
    }


def plot_runtime_security(scale_csv: Path, ev_dir: Path, out_png: Path):
    rows = list(csv.DictReader(scale_csv.open()))
    grouped = defaultdict(list)
    ok_all = True
    for r in rows:
        if r["status"] != "OK":
            ok_all = False
        grouped[(r["kernel"], r["syscall"], int(r["num_rules"]))].append(float(r["p50_ns"]))

    demo_uno = json.loads((ev_dir / "sec_demo_uno.json").read_text())
    demo_base = json.loads((ev_dir / "sec_demo_baseline-clang16.json").read_text())
    att_uno = json.loads((ev_dir / "sec_demo_attacker_uno.json").read_text())
    ben_uno = json.loads((ev_dir / "sec_demo_benign_uno.json").read_text())

    fig, axes = plt.subplots(1, 3, figsize=(16.5, 5.2), gridspec_kw={"width_ratios": [1.0, 1.0, 1.25]})

    rules_list = [0, 6, 12, 20]
    sec_sum = {"all_ok": ok_all, "total_rows": len(rows), "scaling": {}, "demo": {"uno": demo_uno, "baseline-clang16": demo_base}}

    for ax, (sc, title) in zip(axes[:2], [
        ("read", "A. Benign read() Under Mini-Tetragon\n(0, 6, 12, 20 Mid-Function Rules)"),
        ("openat", "B. Benign openat() Under Mini-Tetragon\n(0, 6, 12, 20 Mid-Function Rules)"),
    ]):
        sc_sum = {}
        for k, lbl, col, mk in [
            ("baseline-clang16", "Baseline-clang16 (opt=0/N)", COLOR_BASE, "o"),
            ("uno", "Uno-kprobe (opt=N/N [OPTIMIZED])", COLOR_UNO, "s"),
        ]:
            meds, lo_e, hi_e = [], [], []
            kd = {}
            for n in rules_list:
                st = med_iqr(grouped[(k, sc, n)])
                kd[str(n)] = st
                meds.append(st["median"])
                lo_e.append(max(0.0, st["median"] - st["q25"]))
                hi_e.append(max(0.0, st["q75"] - st["median"]))
            sc_sum[k] = kd
            ax.errorbar(rules_list, meds, yerr=[lo_e, hi_e], label=lbl, color=col,
                        marker=mk, linewidth=2.3, markersize=7, capsize=4)
            for n, m in zip(rules_list, meds):
                other_k = "uno" if k == "baseline-clang16" else "baseline-clang16"
                other_m = med_iqr(grouped[(other_k, sc, n)])["median"]
                dy = 9 if m >= other_m else -11
                va = "bottom" if m >= other_m else "top"
                ax.annotate(f"{m:,.0f}", xy=(n, m), xytext=(0, dy), textcoords="offset points",
                            ha="center", va=va, fontsize=8.3, fontweight="bold", color=col)
        sec_sum["scaling"][sc] = sc_sum
        ax.set_title(title, fontsize=10.5, fontweight="bold")
        ax.set_xlabel("Active Mid-Function Security Rules (N)", fontsize=9.3)
        ax.set_ylabel("Benign Container Syscall p50 (ns)", fontsize=9.3)
        ax.set_xticks(rules_list)
        ax.grid(True, linestyle="--", alpha=0.4)
        ymin, ymax = ax.get_ylim()
        span = ymax - ymin
        ax.set_ylim(max(0, ymin - 0.12 * span), ymax + 0.24 * span)
        ax.legend(loc="upper left", fontsize=8.0, framealpha=0.94)

    # Panel C: Attack Detection & Active cgroup/connect4 Enforcement
    ax3 = axes[2]
    ben_t = next(t for t in demo_uno["targets"] if t["label"] == "benign")
    att_t = next(t for t in demo_uno["targets"] if t["label"] == "attacker")

    cats = [
        "Sensitive\nFile Alert",
        "Execve\nAlert",
        "Priv Creds\nAlert",
        "Escape\nAlert",
        "connect4\nAllowed",
        "connect4\nBLOCKED",
    ]
    ben_vals = [
        ben_t["sensitive_file_alerts"],
        ben_t["exec_alerts"],
        ben_t["priv_alerts"],
        ben_t["escape_alerts"],
        ben_t["net_connect_allowed"],
        ben_t["net_connect_blocked"],
    ]
    att_vals = [
        att_t["sensitive_file_alerts"],
        att_t["exec_alerts"],
        att_t["priv_alerts"],
        att_t["escape_alerts"],
        att_t["net_connect_allowed"],
        att_t["net_connect_blocked"],
    ]

    xc = np.arange(len(cats))
    w = 0.36
    b1 = ax3.bar(xc - w / 2, ben_vals, w, label=f"Benign Container (0 alerts, {ben_t['total_rule_hits']:,} hits filtered)", color=COLOR_OK)
    b2 = ax3.bar(xc + w / 2, att_vals, w, label=f"Attacker Container ({demo_uno['alerts_emitted']} alerts, port 9999 EPERM)", color=COLOR_ALERT)

    for bars, col in [(b1, COLOR_OK), (b2, COLOR_ALERT)]:
        for rect in bars:
            h = rect.get_height()
            ax3.annotate(f"{int(h)}", xy=(rect.get_x() + rect.get_width() / 2, h),
                         xytext=(0, 3), textcoords="offset points", ha="center", va="bottom",
                         fontsize=8.3, fontweight="bold", color=col)

    ax3.set_title("C. Live Intrusion Detection & cgroup_bpf Blocking\n(20 Rules [OPTIMIZED] + cgroup/connect4 Active EPERM)", fontsize=10.5, fontweight="bold")
    ax3.set_xticks(xc)
    ax3.set_xticklabels(cats, fontsize=8.0)
    ax3.set_ylabel("Event / Enforcement Count", fontsize=9.3)
    ax3.set_ylim(0, max(ben_vals + att_vals + [4]) * 1.45)
    ax3.grid(axis="y", linestyle="--", alpha=0.4)
    ax3.legend(loc="upper right", fontsize=7.6, framealpha=0.94)

    enforce_note = (
        f"Active Enforcement Proof (cgroup/connect4):\n"
        f"  Benign  -> :9999 OK={ben_uno['connect_9999_ok']} (errno={ben_uno['connect_9999_errno']})\n"
        f"  Attacker-> :8888 OK={att_uno['connect_8888_ok']} | :9999 OK={att_uno['connect_9999_ok']} (EPERM={att_uno['connect_9999_errno']})"
    )
    ax3.text(0.50, 0.72, enforce_note, transform=ax3.transAxes, ha="center", va="center",
             fontsize=7.3, family="monospace",
             bbox=dict(boxstyle="round,pad=0.3", fc="#FFF8E7", ec="#D4AC0D", alpha=0.94))

    fig.suptitle(
        "Container Runtime Security Agent (Mini-Tetragon 20 Mid-Function Rules + CONFIG_CGROUP_BPF Enforcement)\n"
        "5 Security Domains (FILE_OPEN, FILE_IO, EXECVE, PRIVILEGE, ESCAPE) — 0 RingBuf Alert Drops",
        fontsize=12.2,
        fontweight="bold",
        y=0.99,
    )
    fig.tight_layout(rect=[0, 0, 1, 0.91])
    fig.savefig(out_png, dpi=180)
    plt.close(fig)
    return sec_sum


def plot_pmu_diagnosis(pmu_csv: Path, out_png: Path):
    rows = list(csv.DictReader(pmu_csv.open()))
    syscalls = ["getpid", "read", "statx", "openat", "mmap_munmap"]
    metrics = ["cycles", "insns", "ipc", "branches", "br_misses", "l1i_misses", "itlb_misses", "avg_kernel_ns"]
    grouped = defaultdict(list)
    ok_all = True
    masks = {}
    for r in rows:
        if r["status"] != "OK":
            ok_all = False
        masks[r["kernel"]] = r["enabled_mask"]
        for m in metrics:
            grouped[(r["kernel"], r["syscall"], m)].append(float(r[m]))

    pmu_sum = {"all_ok": ok_all, "total_rows": len(rows), "enabled_masks": masks, "syscalls": {}}
    for sc in syscalls:
        pmu_sum["syscalls"][sc] = {}
        for k in ["baseline-clang16", "uno"]:
            pmu_sum["syscalls"][sc][k] = {m: med_iqr(grouped[(k, sc, m)]) for m in metrics}
        # Compute relative deltas
        deltas = {}
        for m in metrics:
            b = pmu_sum["syscalls"][sc]["baseline-clang16"][m]["median"]
            u = pmu_sum["syscalls"][sc]["uno"][m]["median"]
            deltas[f"{m}_delta"] = u - b
            deltas[f"{m}_pct"] = (100.0 * (u - b) / b) if b > 0 else 0.0
        pmu_sum["syscalls"][sc]["uno_vs_base"] = deltas

    fig, axes = plt.subplots(1, 3, figsize=(16.5, 5.2))
    x = np.arange(len(syscalls))
    w = 0.36
    xlabels = ["getpid", "read\n(pread64)", "statx", "openat", "mmap+\nmunmap"]

    # Panel A: Retired Instructions % increase + absolute delta (extra executed 5B NOPs!)
    ax = axes[0]
    ins_pct = [pmu_sum["syscalls"][s]["uno_vs_base"]["insns_pct"] for s in syscalls]
    cyc_pct = [pmu_sum["syscalls"][s]["uno_vs_base"]["cycles_pct"] for s in syscalls]
    b1 = ax.bar(x - w / 2, ins_pct, w, label="Kernel Retired Instructions (+% = executed 5B NOPs)", color=COLOR_UNO)
    b2 = ax.bar(x + w / 2, cyc_pct, w, label="Kernel CPU Cycles (+% = total static slowdown)", color=COLOR_BASE)
    for bars, col, is_ins in [(b1, COLOR_UNO, True), (b2, COLOR_BASE, False)]:
        for idx, rect in enumerate(bars):
            h = rect.get_height()
            extra = pmu_sum["syscalls"][syscalls[idx]]["uno_vs_base"]["insns_delta" if is_ins else "cycles_delta"]
            lbl = f"{h:+.1f}%\n({extra:+.0f})"
            ax.annotate(lbl, xy=(rect.get_x() + rect.get_width() / 2, h),
                        xytext=(0, 3 if h >= 0 else -16), textcoords="offset points",
                        ha="center", va="bottom" if h >= 0 else "top",
                        fontsize=7.3, fontweight="bold", color=col)
    ax.axhline(0, color="#333333", linewidth=0.8)
    ax.set_title("A. Extra Kernel Instructions vs. CPU Cycles\n(Uno vs. Baseline-clang16, Unprobed)", fontsize=10.5, fontweight="bold")
    ax.set_xticks(x); ax.set_xticklabels(xlabels, fontsize=8.5)
    ax.set_ylabel("Uno Static Increase vs. Baseline-clang16 (%)", fontsize=9.3)
    ymax_a = max(ins_pct + cyc_pct + [10])
    ymin_a = min(ins_pct + cyc_pct + [0])
    ax.set_ylim(min(-5, ymin_a * 1.3), ymax_a * 1.45)
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    ax.legend(loc="upper left", fontsize=7.6, framealpha=0.94)

    # Panel B: L1-Icache Misses per Syscall
    ax = axes[1]
    l1i_b = [pmu_sum["syscalls"][s]["baseline-clang16"]["l1i_misses"]["median"] for s in syscalls]
    l1i_u = [pmu_sum["syscalls"][s]["uno"]["l1i_misses"]["median"] for s in syscalls]
    b1 = ax.bar(x - w / 2, l1i_b, w, label="Baseline-clang16 (no 5B NOPs)", color=COLOR_BASE)
    b2 = ax.bar(x + w / 2, l1i_u, w, label="Uno-kprobe (+16.6% .text bloat)", color=COLOR_UNO)
    for bars, col in [(b1, COLOR_BASE), (b2, COLOR_UNO)]:
        for rect in bars:
            h = rect.get_height()
            ax.annotate(f"{h:.1f}", xy=(rect.get_x() + rect.get_width() / 2, h),
                        xytext=(0, 3), textcoords="offset points", ha="center", va="bottom",
                        fontsize=8.0, fontweight="bold", color=col)
    ax.set_title("B. Kernel L1-Icache Misses per Syscall\n(Direct Hardware Evidence of Code-Bloat Pressure)", fontsize=10.5, fontweight="bold")
    ax.set_xticks(x); ax.set_xticklabels(xlabels, fontsize=8.5)
    ax.set_ylabel("L1-Icache Read Misses / Syscall", fontsize=9.3)
    ax.set_ylim(0, max(l1i_b + l1i_u + [1]) * 1.30)
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    ax.legend(loc="upper left", fontsize=8.0, framealpha=0.94)

    # Panel C: Kernel IPC (Instructions per Cycle) & Branch Misses / iTLB
    ax = axes[2]
    ipc_b = [pmu_sum["syscalls"][s]["baseline-clang16"]["ipc"]["median"] for s in syscalls]
    ipc_u = [pmu_sum["syscalls"][s]["uno"]["ipc"]["median"] for s in syscalls]
    b1 = ax.bar(x - w / 2, ipc_b, w, label="Baseline-clang16 Kernel IPC", color=COLOR_BASE)
    b2 = ax.bar(x + w / 2, ipc_u, w, label="Uno-kprobe Kernel IPC", color=COLOR_UNO)
    for bars, col in [(b1, COLOR_BASE), (b2, COLOR_UNO)]:
        for rect in bars:
            h = rect.get_height()
            ax.annotate(f"{h:.2f}", xy=(rect.get_x() + rect.get_width() / 2, h),
                        xytext=(0, 3), textcoords="offset points", ha="center", va="bottom",
                        fontsize=8.0, fontweight="bold", color=col)
    ax.set_title("C. Kernel Execution Efficiency (IPC = Insns / Cycle)\n(Higher NOP Density vs. Frontend/I-Cache Stalls)", fontsize=10.5, fontweight="bold")
    ax.set_xticks(x); ax.set_xticklabels(xlabels, fontsize=8.5)
    ax.set_ylabel("Kernel Instructions per Cycle (IPC)", fontsize=9.3)
    ax.set_ylim(0, max(ipc_b + ipc_u + [1.0]) * 1.32)
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    ax.legend(loc="upper right", fontsize=8.0, framealpha=0.94)

    fig.suptitle(
        "eBPF + Intel Icelake vPMU Microarchitectural Diagnosis of Uno-kprobe Unprobed Static Overhead\n"
        "Ring-0 Hardware Counters via BPF_MAP_TYPE_PERF_EVENT_ARRAY + bpf_perf_event_read_value() (3 rounds × 20k)",
        fontsize=12.2,
        fontweight="bold",
        y=0.99,
    )
    fig.tight_layout(rect=[0, 0, 1, 0.91])
    fig.savefig(out_png, dpi=180)
    plt.close(fig)
    return pmu_sum


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--results-dir", type=Path, default=Path("/work/results"))
    args = parser.parse_args()
    res = args.results_dir

    summary = {}
    if (res / "runtime_sec_scaling.csv").exists() and (res / "evidence/sec_demo_uno.json").exists():
        summary["runtime_security"] = plot_runtime_security(
            res / "runtime_sec_scaling.csv",
            res / "evidence",
            res / "runtime_security_tetragon.png",
        )
        print(f"[plot_secpmu] wrote {res / 'runtime_security_tetragon.png'}")

    if (res / "pmu_static_diagnosis.csv").exists():
        summary["pmu_diagnosis"] = plot_pmu_diagnosis(
            res / "pmu_static_diagnosis.csv",
            res / "pmu_static_cost_diagnosis.png",
        )
        print(f"[plot_secpmu] wrote {res / 'pmu_static_cost_diagnosis.png'}")

    out_json = res / "secpmu_summary.json"
    out_json.write_text(json.dumps(summary, indent=2) + "\n")
    print(f"[plot_secpmu] wrote {out_json}")


if __name__ == "__main__":
    main()
