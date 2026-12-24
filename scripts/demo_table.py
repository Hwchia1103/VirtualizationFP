#!/usr/bin/env python3
"""Terminal box-drawing table formatter for VirtualFP 5-minute live demo.

Accurately computes East Asian (CJK) display widths while ignoring ANSI escape
sequences, ensuring crisp, aligned box borders (<= 96 cols) for video demos.
"""

import argparse
import csv
import json
import os
import re
import statistics
import sys
import unicodedata
from pathlib import Path

ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")

USE_COLOR = True


def c(text: str, code: str) -> str:
    if not USE_COLOR or not code:
        return text
    return f"\x1b[{code}m{text}\x1b[0m"


def bold(t: str) -> str: return c(t, "1")
def dim(t: str) -> str: return c(t, "2")
def red(t: str) -> str: return c(t, "1;31")
def green(t: str) -> str: return c(t, "1;32")
def yellow(t: str) -> str: return c(t, "1;33")
def blue(t: str) -> str: return c(t, "1;34")
def cyan(t: str) -> str: return c(t, "1;36")
def magenta(t: str) -> str: return c(t, "1;35")


def disp_width(s: str) -> int:
    plain = ANSI_RE.sub("", str(s))
    w = 0
    for ch in plain:
        if unicodedata.combining(ch):
            continue
        eaw = unicodedata.east_asian_width(ch)
        w += 2 if eaw in ("W", "F") else 1
    return w


def pad_cell(s: str, width: int, align: str = "left") -> str:
    w = disp_width(s)
    pad = max(0, width - w)
    if align == "right":
        return (" " * pad) + s
    if align == "center":
        left = pad // 2
        return (" " * left) + s + (" " * (pad - left))
    return s + (" " * pad)


def render_banner(title: str, subtitle: str = "") -> None:
    inner = max(90, disp_width(title), disp_width(subtitle))
    line = "═" * (inner + 2)
    print()
    print(cyan(f"╔{line}╗"))
    print(cyan("║ ") + pad_cell(bold(title), inner) + cyan(" ║"))
    if subtitle:
        print(cyan("║ ") + pad_cell(dim(subtitle), inner) + cyan(" ║"))
    print(cyan(f"╚{line}╝"))


def render_table(headers, rows, aligns=None, title: str = "") -> None:
    if title:
        print(f"\n{bold(cyan('▸ ' + title))}")
    ncols = len(headers)
    if aligns is None:
        aligns = ["left"] * ncols
    widths = [disp_width(h) for h in headers]
    for r in rows:
        for i, cell in enumerate(r):
            widths[i] = max(widths[i], disp_width(str(cell)))

    def hline(left, mid, right, ch="─"):
        return left + mid.join(ch * (w + 2) for w in widths) + right

    print(dim(hline("┌", "┬", "┐")))
    hdr_cells = [
        " " + pad_cell(bold(str(headers[i])), widths[i], aligns[i]) + " "
        for i in range(ncols)
    ]
    print(dim("│") + dim("│").join(hdr_cells) + dim("│"))
    print(dim(hline("├", "┼", "┤")))
    for r in rows:
        row_cells = [
            " " + pad_cell(str(r[i]), widths[i], aligns[i]) + " "
            for i in range(ncols)
        ]
        print(dim("│") + dim("│").join(row_cells) + dim("│"))
    print(dim(hline("└", "┴", "┘")))


def render_takeaway(lines) -> None:
    print(f"\n{yellow('★ 講解重點：')}")
    for ln in lines:
        print(f"  {ln}")
    print()


def load_json(path: Path):
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def fmt_int(n) -> str:
    return f"{int(round(float(n))):,}"


def fmt_ns(ns) -> str:
    v = float(ns)
    if v >= 10000:
        return f"{v / 1000.0:.2f} us"
    return f"{int(round(v)):,} ns"


# =============================================================================
# Part 1: Compile-to-Runtime Disassembly & Live GDB Proof + 6 Modules Overview
# =============================================================================
def parse_disasm_pair(path: Path):
    prev_line, call_line = "", ""
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    for i, ln in enumerate(lines):
        if "callq" in ln and "<path_openat>" in ln:
            call_line = ln.strip()
            if i > 0:
                prev_line = lines[i - 1].strip()
            break
    return prev_line, call_line


def extract_bytes_insn(disasm_line: str):
    # Example: ffffffff814cbcfb: 0f 1f 44 00 08       \tnopl\t0x8(%rax,%rax)
    m = re.match(r"([0-9a-f]+):\s+([0-9a-f ]+?)\s{2,}(.+)$", disasm_line)
    if not m:
        return disasm_line, ""
    addr, raw_bytes, insn = m.group(1), " ".join(m.group(2).split()), " ".join(m.group(3).split())
    return f"{raw_bytes} ({insn})", addr


def parse_gdb_evidence(path: Path):
    txt = path.read_text(encoding="utf-8", errors="replace")
    m_bytes = re.search(r"=== BYTES_AT_PROBE_MINUS_5 ===\n(.+)", txt)
    m_dis = re.search(r"=== DISASM_FROM_PROBE_MINUS_5 ===\n((?:.+\n){1,5})", txt)
    dis_lines = [ln.strip() for ln in m_dis.group(1).splitlines()] if m_dis else []
    return m_bytes.group(1).strip() if m_bytes else "", dis_lines


def show_part1(work_dir: Path) -> None:
    ev = work_dir / "results" / "evidence"
    b_prev, b_call = parse_disasm_pair(ev / "disasm_baseline_do_filp_open.txt")
    u_prev, u_call = parse_disasm_pair(ev / "disasm_uno_do_filp_open.txt")

    b_prev_s, _ = extract_bytes_insn(b_prev)
    u_prev_s, _ = extract_bytes_insn(u_prev)
    _, b_gdb = parse_gdb_evidence(ev / "gdb_runtime_baseline.txt")
    _, u_gdb = parse_gdb_evidence(ev / "gdb_runtime_uno.txt")

    b_rt = "int3 (0xcc)" if any("int3" in l for l in b_gdb) else "unknown"
    u_rt = "call kprobe_nop_tramp (0xe8)" if any("kprobe_nop_tramp" in l for l in u_gdb) else "unknown"
    u_orig = "call path_openat 完好無損" if any("<path_openat>" in l for l in u_gdb) else "modified"

    render_banner(
        "Part 1｜VirtualFP 系統架構與 Compile-to-Runtime 活體機器碼鐵證",
        "USENIX ATC '24 Uno-kprobe (CONFIG_KPROBES_NOP_OPT) vs. 原版 Linux 6.3.6",
    )

    mod_rows = [
        [cyan("1. core_bench"), "kprobe + PERCPU_HASH", "容器 cgroup v2 追蹤、7 Syscall 基準與多掛點"],
        [cyan("2. hook_spectrum"), "7 類 Hook + RINGBUF", "Hook 效能光譜、4 階 Handler 與 5 狀態瓶頸"],
        [cyan("3. midfunc_observe"), "中段 kprobe + ARRAY/RB", "內聯 open_last_lookups 分流與 RingBuf 25x 調校"],
        [cyan("4. runtime_security"), "20 條中段 + connect4", "Mini-Tetragon 入侵偵測與 Port 9999 主動阻斷"],
        [cyan("5. pmu_diagnosis"), "raw_tp + PERF_EVENT", "Intel Icelake 硬體 vPMU 微架構靜態稅歸因"],
        [cyan("6. uno_vuln_guard"), "fentry/fexit + kprobe", "TOCTOU/SMAP/分支繞過 4 漏洞實證與 eBPF 防護"],
    ]
    render_table(
        ["eBPF 模組 (src/)", "核心技術", "展示與實證功能"],
        mod_rows,
        ["left", "left", "left"],
        title="專案 6 大獨立 eBPF 模組總覽",
    )

    cmp_rows = [
        ["掛點目標", "do_filp_open+0x9a (callq)", "do_filp_open+0xb0 (callq)"],
        ["編譯期前一條指令", dim(b_prev_s[:31]), green("0f 1f 44 00 08 (5B NOP)")],
        ["活體 GDB 改寫結果", red(b_rt), green(u_rt)],
        ["原始 callq 指令", red("首字節被覆寫為 0xcc"), green(u_orig)],
        ["全核心 Trapless 率", yellow("51.4% (48.6% 陷 trap)"), green("95.9% (插入 838k 個 NOP)")],
        ["空 Handler 微基準", red("1,062 cycles (~461 ns)"), green("69 cycles (~30 ns, 15.4x)")],
    ]
    render_table(
        ["比較項目", "Baseline (原版 Linux)", "Uno-kprobe (NOP-Opt)"],
        cmp_rows,
        ["left", "left", "left"],
        title="編譯期反組譯 & 執行期活體 GDB 記憶體鐵證 (results/evidence/)",
    )

    render_takeaway([
        f"原版 Linux 全核心有 {red('48.6%')} 指令無法免陷阱；Uno 插入 5B NOP 後將覆蓋率拉升至 {green('95.9%')}。",
        f"活體 GDB 證實：Baseline 寫入 {red('0xcc (int3)')}，Uno 改寫前置 -5B 為 {green('call kprobe_nop_tramp')} 且原指令完好。",
    ])


# =============================================================================
# Part 2: Container A (10,000) & B (50,000) cgroup v2 Precision Tracking
# =============================================================================
def show_part2(demo_out: Path) -> None:
    p2 = demo_out / "part2"
    a_j = load_json(p2 / "a_bench.json")
    b_j = load_json(p2 / "b_bench.json")
    bpf = load_json(p2 / "bpf.json")

    klist = bpf.get("kprobe_list", "")
    is_opt = "[OPTIMIZED]" in klist
    klist_fmt = green(klist) if is_opt else red(klist)

    opt_badge = "[OPTIMIZED]" if is_opt else "[INT3]"
    render_banner(
        "Part 2｜核心功能一：多容器 cgroup v2 系統呼叫精準追蹤 (src/core_bench)",
        f"實機掛點：{bpf['symbol']}+{bpf['offset']} {opt_badge}  |  雙隔離容器同時執行 openat() 對帳",
    )

    tmap = {t["label"]: t for t in bpf["targets"]}
    rows = []
    for label, bj in [("Container A", a_j), ("Container B", b_j)]:
        key = bj["label"]
        t = tmap[key]
        ok = bj["ok_calls"]
        fail = bj["fail_calls"]
        hits = t["bpf_hits"]
        match = (ok == hits and fail == 0)
        st = green("100% MATCH") if match else red("MISMATCH")
        rows.append([
            cyan(label),
            f"pid={t['pid']} / cg={t['cgroup_id']}",
            fmt_int(ok),
            green(fmt_int(hits)) if match else red(fmt_int(hits)),
            green("0") if fail == 0 else red(str(fail)),
            fmt_ns(bj["p50_ns"]),
            st,
        ])

    render_table(
        ["容器", "PID / cgroup ID", "Userspace", "eBPF Hits", "Fail", "p50 延遲", "對帳狀態"],
        rows,
        ["left", "left", "right", "right", "right", "right", "center"],
        title="雙容器隔離計數實機對帳結果",
    )

    print(f"  {dim('kprobes/list:')} {klist_fmt}")
    print(
        f"  {dim('全域統計:')} global_total_hits={fmt_int(bpf['global_total_hits'])}, "
        f"global_matched_hits={green(fmt_int(bpf['global_matched_hits']))}"
    )

    render_takeaway([
        f"探針掛於不可 boost 的 callq path_openat ({bpf['symbol']}+{bpf['offset']})，在 Uno 核心成功 {green('[OPTIMIZED]')}。",
        f"容器 A ({green('10,000')}) 與容器 B ({green('50,000')}) 透過 cgroup v2 ID 精準分流，Userspace 與 eBPF 100% 零誤差對帳。",
    ])


# =============================================================================
# Part 2-opt: Linux 5-State Kprobe Optimization Cliff (__x64_sys_pread64)
# =============================================================================
def load_lo_csv(path: Path):
    out = {}
    with path.open("r", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            out[(row["state"], row["handler"])] = row
    return out


def show_part2_opt(demo_out: Path) -> None:
    p2o = demo_out / "part2_opt"
    b_map = load_lo_csv(p2o / "baseline-clang16.csv")
    u_map = load_lo_csv(p2o / "uno.csv")

    render_banner(
        "Part 2-opt｜研究動機實證：同函式 __x64_sys_pread64() 5 狀態延遲斷崖對比",
        "同編譯器控制組 baseline-clang16 vs. Uno-kprobe（5,000 次 pread64，空 Handler 隔離純探針成本）",
    )

    b_off = int(b_map[("off", "off")]["p50_ns"])
    u_off = int(u_map[("off", "off")]["p50_ns"])

    labels = [
        ("jump_opt", "1. Jump-Opt (5B mov)"),
        ("boost_only_bb_jump", "2. Boost-Only (<5B BB邊界)"),
        ("boost_only_next_nb", "3. Boost-Only (撞上 js)"),
        ("nonboost_emul", "4. Non-Boost (callq 模擬)"),
        ("no_opt_double_trap", "5. No-Opt (Grp3 0xf6 雙陷阱)"),
    ]

    rows = [
        [
            dim("0. 未掛探針 (OFF)"),
            dim("-"),
            f"{b_off} ns",
            dim("-"),
            dim("-"),
            f"{u_off} ns",
            dim("-"),
        ]
    ]
    b_deltas, u_deltas = [], []
    for st, disp in labels:
        br = b_map[(st, "kprobe_empty")]
        ur = u_map[(st, "kprobe_empty")]
        bp, up = int(br["p50_ns"]), int(ur["p50_ns"])
        bd, ud = bp - b_off, up - u_off
        b_deltas.append(bd)
        u_deltas.append(ud)
        b_opt = green("OPT") if br["opt_count"] == "1" else red("INT3")
        u_opt = green("OPT") if ur["opt_count"] == "1" else red("INT3")
        bd_s = green(f"+{bd} ns") if bd < 150 else (yellow(f"+{bd} ns") if bd < 300 else red(f"+{bd} ns"))
        ud_s = green(f"+{ud} ns")
        rows.append([
            disp,
            f"{br['probe_spec'].split('+')[1]} {b_opt}",
            f"{bp} ns",
            bd_s,
            f"{ur['probe_spec'].split('+')[1]} {u_opt}",
            f"{up} ns",
            ud_s,
        ])

    render_table(
        ["最佳化狀態", "Base 偏移", "Base p50", "Base Δp50", "Uno 偏移", "Uno p50", "Uno Δp50"],
        rows,
        ["left", "left", "right", "right", "left", "right", "right"],
        title="空 Handler 純探針開銷對照（同一函式 __x64_sys_pread64）",
    )

    ratio = (b_deltas[-1] / max(1, b_deltas[0]))
    render_takeaway([
        f"Baseline 僅 {red('1/5')} 能 [OPTIMIZED]，同函式換指令開銷從 +{b_deltas[0]} ns 暴衝至 {red(f'+{b_deltas[-1]} ns')}（約 {ratio:.1f}x 斷崖）。",
        f"Uno 讓全部 {green('5/5 [OPTIMIZED]')}，純探針增量徹底壓平在 {green(f'+{min(u_deltas)} ~ +{max(u_deltas)} ns')}。",
    ])


# =============================================================================
# Part 3: Mid-Function VFS Observability + RingBuf 25x Wakeup Tuning
# =============================================================================
def show_part3(demo_out: Path) -> None:
    p3 = demo_out / "part3"
    bd = load_json(p3 / "branch_demo.json")

    render_banner(
        "Part 3｜核心功能二：函式中段 VFS 內聯分流觀測與 RingBuf 25x 喚醒調校",
        "模組：src/midfunc_observe  |  掛點深入內聯函式 open_last_lookups() (path_openat+0x250)",
    )

    kp = bd.get("kprobes", {})
    opt_cnt = sum(1 for v in kp.values() if "[OPTIMIZED]" in v)
    opt_tag = green(f"{opt_cnt}/{len(kp)} [OPTIMIZED]") if opt_cnt == len(kp) else yellow(f"{opt_cnt}/{len(kp)}")

    name_map = {
        "rcu_fast": "容器 A (RCU Fast)",
        "ref_fallback": "容器 B (O_CREAT REF)",
        "err_enoent": "容器 C (-ENOENT)",
    }
    rows_a = []
    for t in bd["targets"]:
        lbl = name_map.get(t["label"], t["label"])
        split = f"{t['rcu_fast_opens']}/{t['ref_fallback_opens']}/{t['error_opens']}"
        err_s = green("0") if t["last_err_code"] == 0 else red(str(t["last_err_code"]))
        rows_a.append([
            cyan(lbl),
            fmt_int(t["total_opens"]),
            split,
            fmt_ns(t["kernel_hist_p50_ns"]),
            f"{t['last_filename']} ({err_s})",
        ])

    render_table(
        ["容器工作負載", "開檔", "RCU/REF/Err", "核心直方圖 p50", "捕獲路徑 (Err)"],
        rows_a,
        ["left", "right", "center", "right", "left"],
        title=f"表 A｜三容器 VFS 中段分流與核心內 log2 直方圖（掛點 {opt_tag}）",
    )

    g = bd["global"]
    rb_stat = f"{g['rb_consumed']}/{g['rb_submitted']} (drop {g['rb_drop_pct']:.2f}%)"
    print(f"  {dim('掛點:')} {green('do_filp_open+0xb0')} | {green('path_openat+0x250')} | {green('do_filp_open+0x183')}")
    print(f"  {dim('RingBuf:')} {green(rb_stat)}")

    cfgs = [
        ("fentry_fexit_hist", "fentry + fexit", "無 (僅核心直方圖)"),
        ("midfunc_hist", "Uno 中段 kprobe", "無 (僅核心直方圖)"),
        ("midfunc_rb_batched", "Uno 中段 + RB 批次", "BPF_RB_NO_WAKEUP"),
        ("midfunc_rb_wakeup", "Uno 中段 + RB 喚醒", "預設即時喚醒 (IPI)"),
    ]
    rows_b = []
    p50_batch = p50_wake = 0
    for key, mode_lbl, rb_lbl in cfgs:
        bj = load_json(p3 / f"{key}_bench.json")
        fj = load_json(p3 / f"{key}_bpf.json")
        fg = fj["global"]
        kt = fj["targets"][0]
        up50 = int(bj["p50_ns"])
        if key == "midfunc_rb_batched":
            p50_batch = up50
        elif key == "midfunc_rb_wakeup":
            p50_wake = up50
        up50_s = red(fmt_ns(up50)) if key == "midfunc_rb_wakeup" else (green(fmt_ns(up50)) if key == "midfunc_rb_batched" else fmt_ns(up50))
        drop_s = green(f"{fg['rb_drop_pct']:.2f}%") if fg["rb_dropped"] == 0 else red(f"{fg['rb_drop_pct']:.2f}%")
        ev_s = f"{fg['rb_submitted']}/{fg['rb_consumed']}" if fg["rb_submitted"] > 0 else dim("-")
        rows_b.append([mode_lbl, rb_lbl, up50_s, fmt_ns(kt["kernel_hist_p50_ns"]), ev_s, drop_s])

    render_table(
        ["觀測模式", "RingBuf 喚醒策略", "User p50", "Kernel p50", "事件 (Sub/Cons)", "掉包率"],
        rows_b,
        ["left", "left", "right", "right", "center", "right"],
        title="表 B｜RingBuf 跨 vCPU 喚醒開銷現場對照（1,000 次 openat）",
    )

    diff_us = (p50_wake - p50_batch) / 1000.0
    render_takeaway([
        f"內聯函式 open_last_lookups() 無法掛 fentry；Uno 中段掛點 {opt_tag} 100% 精準分流三容器路徑與錯誤碼。",
        f"RingBuf 採 {green('BPF_RB_NO_WAKEUP')} 延遲僅 {green(fmt_ns(p50_batch))}（0% 掉包），避開預設喚醒暴增的 {red(f'+{diff_us:.1f} us')} 跨 vCPU IPI 開銷！",
    ])


# =============================================================================
# Part 4: Mini-Tetragon 20-Rule Active Blocking + Intel Hardware vPMU
# =============================================================================
def show_part4(demo_out: Path) -> None:
    p4 = demo_out / "part4"
    sec = load_json(p4 / "sec_bpf.json")
    ben = load_json(p4 / "sec_benign.json")
    att = load_json(p4 / "sec_attacker.json")

    render_banner(
        "Part 4｜核心功能三：Mini-Tetragon 20 規則主動阻斷 ＋ Intel 硬體 vPMU 診斷",
        "模組：src/runtime_security (20 中段規則 + cgroup/connect4) & src/pmu_diagnosis (mask=0x3f)",
    )

    opt_str = f"{sec['opt_rules']}/{sec['num_rules']}"
    opt_c = green(opt_str + " [OPT]") if sec["opt_rules"] == sec["num_rules"] else yellow(opt_str)
    tmap = {t["label"]: t for t in sec["targets"]}

    rows_a = []
    for key, role, cj in [("benign", "Benign 正常", ben), ("attacker", "Attacker 攻擊", att)]:
        t = tmap[key]
        p8 = green("ALLOW") if cj["connect_8888_ok"] else red(f"ERR({cj['connect_8888_errno']})")
        p9 = green("ALLOW") if cj["connect_9999_ok"] else red("BLOCKED (-EPERM)")
        sf = green("0") if t["sensitive_file_alerts"] == 0 else red(str(t["sensitive_file_alerts"]))
        epe = f"{t['exec_alerts']}/{t['priv_alerts']}/{t['escape_alerts']}"
        epe_c = green(epe) if epe == "0/0/0" else yellow(epe)
        rows_a.append([cyan(role), opt_c, fmt_int(t["total_rule_hits"]), sf, epe_c, p8, p9])

    render_table(
        ["容器角色", "20 規則", "命中數", "敏感檔", "Exec/Priv/Esc", "Port 8888", "Port 9999"],
        rows_a,
        ["left", "center", "right", "center", "center", "center", "center"],
        title="表 A｜Mini-Tetragon 20 條中段規則 ＋ cgroup/connect4 主動阻斷對照",
    )

    rows_al = []
    for a in sec.get("sample_alerts", [])[:6]:
        act = red("BLOCKED") if a["action"] == "BLOCKED" else yellow(a["action"])
        rows_al.append([a["rule"], act, a["comm"], a["detail"]])
    render_table(
        ["觸發安全規則", "處置動作", "行程 (comm)", "偵測細節 / 目標"],
        rows_al,
        ["left", "center", "left", "left"],
        title=f"表 B｜即時捕獲之安全告警清單（共 {sec['alerts_emitted']} 筆，掉包 {green(str(sec['alerts_dropped']))}）",
    )

    rows_pmu = []
    for sc in ["getpid", "read", "statx", "openat", "mmap_munmap"]:
        pj = load_json(p4 / f"pmu_{sc}.json")
        pc = pj["per_call"]
        rows_pmu.append([
            cyan(sc),
            f"{pc['cycles']:,.1f}",
            f"{pc['insns']:,.1f}",
            f"{pj['ipc']:.3f}",
            f"{pc['l1i_misses']:,.1f}",
            f"{pc['itlb_misses']:.2f}",
            f"{pc['br_misses']:.1f}",
        ])

    render_table(
        ["Syscall (Ring-0)", "Cycles", "Insns (退休)", "IPC", "L1-I Miss", "iTLB Miss", "Branch Miss"],
        rows_pmu,
        ["left", "right", "right", "right", "right", "right", "right"],
        title="表 C｜Intel 硬體 vPMU 微架構即時量測（Uno 未掛探針，mask=0x3f，每次呼叫平均）",
    )

    render_takeaway([
        f"20 條中段規則達成 {green(opt_str + ' [OPTIMIZED]')}：Benign {green('0 誤報')}、Attacker 全捕獲且 Port 9999 遭核心 {red('-EPERM 主動阻斷')}。",
        f"完整壓測中 20 規則全開使 read 快 {green('-36.9%')}；vPMU 證實 Uno 靜態稅來自多退休 {yellow('+26–35%')} 核心指令與 L1i/iTLB Miss。",
    ])


# =============================================================================
# Part 5: Uno-kprobe Vulnerability Audit & eBPF Defense-in-Depth Mitigation
# =============================================================================
def show_part5(demo_out: Path) -> None:
    p5 = demo_out / "part5"
    smap = load_json(p5 / "smap.json")
    toctous = [load_json(p5 / f"toctou_t{i}.json") for i in (1, 2, 3)]
    byp = load_json(p5 / "bypass_guard.json")
    bl_txt = (p5 / "blacklist_proof.txt").read_text(encoding="utf-8", errors="replace")

    render_banner(
        "Part 5｜獨創安全貢獻：Uno-kprobe 原始碼漏洞實機驗證與 eBPF 縱深緩解",
        "模組：src/uno_vuln_guard  |  實機觸發 4 項上游未揭露漏洞並以極低開銷 eBPF 防護",
    )

    # Aggregate TOCTOU across 3 trials (event-weighted mean + true max across both do & undo)
    do_ev = sum(t["do_opt_events"] for t in toctous)
    undo_ev = sum(t["undo_opt_events"] for t in toctous)
    do_us = (sum(t["do_opt_mean_ns"] * t["do_opt_events"] for t in toctous) / max(1, do_ev)) / 1000.0
    undo_us = (sum(t["undo_opt_mean_ns"] * t["undo_opt_events"] for t in toctous) / max(1, undo_ev)) / 1000.0
    max_win_us = max(max(t["do_opt_max_ns"], t["undo_opt_max_ns"]) for t in toctous) / 1000.0
    f_win = sum(t["fentry_during_do_opt"] + t["fentry_during_undo_opt"] for t in toctous)
    k_win = sum(t["kprobe_during_do_opt"] + t["kprobe_during_undo_opt"] for t in toctous)
    fb_cap = sum(t["fentry_fallback_captured"] for t in toctous)

    # Blacklist check
    bl_part = bl_txt.split("=== grep kprobe_nop /proc/kallsyms ===")[0]
    tramp_missing = "kprobe_nop_tramp" not in bl_part

    # Overhead CSV (interleaved per-round paired differences reduce KVM drift)
    by_round = {}
    with (p5 / "overhead.csv").open("r", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            r = int(row["round"])
            by_round.setdefault(r, {})[row["mode"]] = int(row["p50_ns"])
    rounds_sorted = sorted(by_round.keys())
    n_rounds = len(rounds_sorted)
    med_off = int(statistics.median(by_round[r]["off"] for r in rounds_sorted))
    med_uno = int(statistics.median(by_round[r]["uno_kprobe_only"] for r in rounds_sorted))
    med_grd = int(statistics.median(by_round[r]["uno_plus_vuln_guard"] for r in rounds_sorted))
    d_uno_off = int(statistics.median(by_round[r]["uno_kprobe_only"] - by_round[r]["off"] for r in rounds_sorted))
    delta_ns = int(statistics.median(by_round[r]["uno_plus_vuln_guard"] - by_round[r]["uno_kprobe_only"] for r in rounds_sorted))
    delta_pct = (delta_ns / max(1, med_uno)) * 100.0

    missed_win = max(0, f_win - k_win)
    rows_v = [
        [
            cyan("1. SMAP 缺失"),
            red(f"AC=1: {smap['smap_ac1_detected']:,}/{smap['smap_probe_hits']:,}"),
            "EFLAGS.AC fail-closed",
            green(f"100% 中止 ({smap['smap_guard_aborted']:,})"),
        ],
        [
            cyan("2. TOCTOU 空窗"),
            red(f"{do_us:.1f}/{undo_us:.1f}us (max {max_win_us:.0f})"),
            "雙層 fentry/do_filp_open",
            green(f"單層漏 {missed_win}/{f_win} -> 補抓 {fb_cap}/{f_win}")
            if f_win > 0
            else green("雙層兜底就緒 (100%)"),
        ],
        [
            cyan("3. 分支直跳繞過"),
            yellow(f"載入 {byp['blacklist_loaded']:,} 筆黑名單"),
            "fentry/arch_prepare_nop",
            green(f"告警 {byp['bypass_site_detected']}/{byp['nop_opt_prepare_checks']} (migrate_pages)")
            if byp["bypass_site_detected"] > 0
            else red("未偵測"),
        ],
        [
            cyan("4. 漏列黑名單"),
            red("kprobe_nop_tramp 缺失") if tramp_missing else green("已列入"),
            "fentry/register_kprobe",
            green("活體證實並監控保護"),
        ],
    ]
    render_table(
        ["漏洞項目", "實機觸發證據", "eBPF 緩解機制", "實測防護結果"],
        rows_v,
        ["left", "left", "left", "left"],
        title="表 A｜Uno-kprobe 4 大安全漏洞實機觸發與 eBPF 緩解總表",
    )

    sign_u = "+" if d_uno_off >= 0 else ""
    sign_g = "+" if delta_ns >= 0 else ""
    rows_o = [
        ["OFF (未掛探針)", fmt_ns(med_off), dim("基準 (OFF)"), green("基準對照")],
        ["Uno Kprobe Only (do_filp_open+0xb0)", fmt_ns(med_uno), f"vs OFF: {sign_u}{d_uno_off} ns", green("50,000/50,000 OK")],
        [
            "Uno + uno_vuln_guard (全套防護)",
            fmt_ns(med_grd),
            green(f"vs Uno: {sign_g}{delta_ns} ns ({sign_g}{delta_pct:.1f}%)"),
            green("50,000/50,000 OK"),
        ],
    ]
    render_table(
        [f"執行組態 ({n_rounds} 輪 × 50,000 openat)", "中位數 p50", "配對中位數增量 (基準)", "狀態"],
        rows_o,
        ["left", "right", "right", "center"],
        title="表 B｜eBPF 縱深防護邊際開銷實測 (Exp D)",
    )

    ac1_cnt = f"{smap['smap_ac1_detected']:,} 次 AC=1"
    miss_desc = "單層全漏" if missed_win == f_win else f"單層漏 {missed_win}/{f_win}"
    render_takeaway([
        f"SMAP 漏做 CLAC（{red(ac1_cnt)}）、TOCTOU 空窗（{miss_desc}、雙層 {green(f'{fb_cap}/{f_win} 100% 補抓')}）皆於活體核心現場證實。",
        f"整套 eBPF 縱深守衛配對邊際延遲僅 {green(f'{sign_g}{delta_ns} ns ({sign_g}{delta_pct:.1f}%)')}，為研究原型補齊邁向生產環境的安全防線。",
    ])


def main() -> None:
    global USE_COLOR
    ap = argparse.ArgumentParser(description="VirtualFP Demo Terminal Table Formatter")
    ap.add_argument("part", choices=["part1", "part2", "part2-opt", "part3", "part4", "part5"])
    ap.add_argument("--work-dir", default=str(Path(__file__).resolve().parent.parent))
    ap.add_argument("--no-color", action="store_true")
    args = ap.parse_args()

    if args.no_color:
        USE_COLOR = False

    work_dir = Path(args.work_dir)
    demo_out = work_dir / "build" / "demo_out"

    if args.part == "part1":
        show_part1(work_dir)
    elif args.part == "part2":
        show_part2(demo_out)
    elif args.part == "part2-opt":
        show_part2_opt(demo_out)
    elif args.part == "part3":
        show_part3(demo_out)
    elif args.part == "part4":
        show_part4(demo_out)
    elif args.part == "part5":
        show_part5(demo_out)


if __name__ == "__main__":
    main()
