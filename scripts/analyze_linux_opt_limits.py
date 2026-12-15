#!/usr/bin/env python3
"""
Exact static analysis of Linux 6.3.6 x86-64 Kprobe optimization limitations:
  1. Boosting (can_boost() in arch/x86/kernel/kprobes/core.c)
  2. Jump-Optimization (can_optimize() + copy_optimized_instructions() in opt.c)
  3. Uno-kprobe rescue (preceding 5-byte NOP 0f 1f 44 00 08 in nop-opt.c,
     plus following 5-byte NOP creating >=5B room for boostable short insns)

Produces:
  - results/linux_opt_limits_summary.json  (exact Paper Table 1 + Table 2 breakdown)
  - results/evidence/linux_opt_candidates.json  (verified candidate sites per tier)
"""

import json
import re
import struct
import subprocess
import sys
from collections import Counter
from pathlib import Path

UNO_NOP5 = bytes([0x0F, 0x1F, 0x44, 0x00, 0x08])
JMP32_INSN_SIZE = 5
PREFIX_BYTES = {0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65, 0x66, 0x67, 0xF0, 0xF2, 0xF3}

# Exact twobyte_is_boostable[256] bitmap from arch/x86/kernel/kprobes/core.c
TWOBYTE_ROWS = [
    (0x00, [0, 0, 1, 1, 0, 0, 1, 0, 1, 1, 0, 0, 0, 0, 0, 0]),
    (0x10, [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
    (0x20, [1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
    (0x30, [0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
    (0x40, [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]),
    (0x50, [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
    (0x60, [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 1, 1]),
    (0x70, [0, 0, 0, 0, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 1, 1]),
    (0x80, [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
    (0x90, [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]),
    (0xA0, [1, 1, 0, 1, 1, 1, 0, 0, 1, 1, 0, 1, 1, 1, 0, 1]),
    (0xB0, [1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 1, 1, 1, 1, 1]),
    (0xC0, [1, 1, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1]),
    (0xD0, [0, 1, 1, 1, 0, 1, 0, 0, 1, 1, 0, 1, 1, 1, 0, 1]),
    (0xE0, [0, 1, 1, 0, 0, 1, 0, 0, 1, 1, 0, 1, 1, 1, 0, 1]),
    (0xF0, [0, 1, 1, 1, 0, 1, 0, 0, 1, 1, 1, 0, 1, 1, 1, 0]),
]
TWOBYTE_BOOSTABLE = {}
for base, bits in TWOBYTE_ROWS:
    for j, b in enumerate(bits):
        TWOBYTE_BOOSTABLE[base + j] = bool(b)

TARGET_FUNCS = {
    "vfs_read",
    "__x64_sys_pread64",
    "shmem_file_read_iter",
    "do_filp_open",
    "do_sys_openat2",
    "build_open_flags",
    "alloc_fd",
    "__task_pid_nr_ns",
}


def load_symbols_and_extable(vmlinux: Path):
    """Extract __ex_table faulting IPs and indirect thunk ranges from vmlinux."""
    sec_out = subprocess.check_output(["readelf", "-SW", str(vmlinux)], text=True)
    ex_vma = ex_off = ex_size = 0
    for line in sec_out.splitlines():
        if "__ex_table" in line:
            m = re.search(r"__ex_table\s+\S+\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)", line)
            if m:
                ex_vma = int(m.group(1), 16)
                ex_off = int(m.group(2), 16)
                ex_size = int(m.group(3), 16)
                break

    ex_addrs = set()
    if ex_size > 0:
        with open(vmlinux, "rb") as f:
            f.seek(ex_off)
            raw = f.read(ex_size)
        for pos in range(0, len(raw) - 11, 12):
            rel_insn = struct.unpack_from("<i", raw, pos)[0]
            ip = (ex_vma + pos + rel_insn) & 0xFFFFFFFFFFFFFFFF
            ex_addrs.add(ip)

    nm_out = subprocess.check_output(["nm", "-S", "-n", str(vmlinux)], text=True)
    sym_addrs = {}
    func_ranges = {}
    want = {
        "__indirect_thunk_start",
        "__indirect_thunk_end",
        "__x86_return_thunk",
        "__entry_text_start",
        "__entry_text_end",
    }
    for line in nm_out.splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[2] in want:
            sym_addrs[parts[2]] = int(parts[0], 16)
        elif len(parts) >= 4:
            addr = int(parts[0], 16)
            size = int(parts[1], 16)
            stype = parts[2]
            name = parts[3]
            if name in want:
                sym_addrs[name] = addr
            if stype in ("t", "T", "w", "W") and size > 0 and not name.startswith("__cfi_"):
                func_ranges[addr] = addr + size

    return ex_addrs, sym_addrs, func_ranges


def parse_opcode_info(raw_bytes: bytes):
    i = 0
    n = len(raw_bytes)
    prefixes = []
    while i < n and (raw_bytes[i] in PREFIX_BYTES or (0x40 <= raw_bytes[i] <= 0x4F)):
        prefixes.append(raw_bytes[i])
        i += 1
    if i >= n:
        return prefixes, None, None, None, None
    op1 = raw_bytes[i]
    op2 = raw_bytes[i + 1] if (op1 == 0x0F and i + 1 < n) else None
    op3 = raw_bytes[i + 2] if (op1 == 0x0F and op2 in (0x38, 0x3A) and i + 2 < n) else None
    if op3 is not None:
        modrm = raw_bytes[i + 3] if i + 3 < n else None
    elif op2 is not None:
        modrm = raw_bytes[i + 2] if i + 2 < n else None
    else:
        modrm = raw_bytes[i + 1] if i + 1 < n else None
    return prefixes, op1, op2, op3, modrm


def classify_boost(addr: int, raw_bytes: bytes, mnemonic: str, asm: str, ex_addrs: set, ret_thunk_addr: int):
    """
    Reproduce Linux 6.3.6 can_boost() + emulate_op() (ret) and return (can_boost, reason).
    Note: At boot on Intel Icelake, `cs jmp __x86_return_thunk` is patched to `ret` (`0xc3`),
    which is handled by kprobe_emulate_ret (not boostable / RIP-changing).
    """
    if addr in ex_addrs:
        return False, "ex_table"

    if ret_thunk_addr and "__x86_return_thunk" in asm:
        return False, "rip_changing"

    prefixes, op1, op2, op3, modrm = parse_opcode_info(raw_bytes)
    if op1 is None:
        return False, "other"

    if op1 in (0x62, 0xC4, 0xC5):
        return False, "three_byte_or_2b"

    if op1 == 0x0F:
        if op2 in (0x38, 0x3A) or op2 is None:
            return False, "three_byte_or_2b"
        if 0x80 <= op2 <= 0x8F:
            return False, "rip_changing"
        if not TWOBYTE_BOOSTABLE.get(op2, False):
            return False, "three_byte_or_2b"
        return True, "ok"

    # 1-byte opcode prefix checks (core.c lines 156-163)
    if 0x2E in prefixes or 0x67 in prefixes:
        return False, "prefix_override"

    # RIP-changing (calls, jumps, jcc, ret, loop)
    if (
        (0x70 <= op1 <= 0x7F)
        or (0xE0 <= op1 <= 0xE3)
        or op1 in (0x9A, 0xC2, 0xC3, 0xCA, 0xCB, 0xE8, 0xE9, 0xEA, 0xEB)
    ):
        return False, "rip_changing"

    # Grp 2/3/4, sw exceptions, FPU ESC, HLT/LOCK/REP
    if (
        (0xC0 <= op1 <= 0xC1)
        or (0xCC <= op1 <= 0xCE)
        or (0xD0 <= op1 <= 0xD3)
        or op1 == 0xD6
        or (0xD8 <= op1 <= 0xDF)
        or (0xF0 <= op1 <= 0xF4)
        or (0xF6 <= op1 <= 0xF7)
        or op1 == 0xFE
    ):
        return False, "grp2345_adhoc"

    if op1 == 0xFF:
        if modrm is not None and ((modrm >> 3) & 7) == 4:
            return True, "ok"  # Indirect jmp is boostable in core.c
        if modrm is not None and ((modrm >> 3) & 7) in (2, 3, 5):
            return False, "rip_changing"
        return False, "grp2345_adhoc"

    return True, "ok"


def get_rel_branch_target(raw_bytes: bytes, asm: str):
    _, op1, op2, _, _ = parse_opcode_info(raw_bytes)
    is_j = (
        op1 in (0xE0, 0xE1, 0xE2, 0xE3, 0xE9, 0xEB)
        or (op1 is not None and 0x70 <= op1 <= 0x7F)
        or (op1 == 0x0F and op2 is not None and 0x80 <= op2 <= 0x8F)
    )
    if not is_j:
        return None
    m = re.search(r"\b([0-9a-f]{12,16})\b", asm)
    return int(m.group(1), 16) if m else None


def is_real_indirect_jump(raw_bytes: bytes, jump_target, thunk_start: int, ret_thunk_addr: int, thunk_end: int):
    """
    True runtime indirect jump check (excluding __x86_return_thunk which apply_returns()
    patches to `ret` at boot on Intel CPUs).
    """
    _, op1, op2, _, modrm = parse_opcode_info(raw_bytes)
    if op1 == 0xFF and modrm is not None and (((modrm >> 3) & 7) & 6) == 4:
        return True
    if op1 == 0xEA:
        return True
    if jump_target is not None:
        if ret_thunk_addr and jump_target == ret_thunk_addr:
            return False
        if thunk_start <= jump_target < (ret_thunk_addr or thunk_end):
            if (
                op1 in (0xE0, 0xE1, 0xE2, 0xE3, 0xE9, 0xEB)
                or (0x70 <= (op1 or 0) <= 0x7F)
                or (op1 == 0x0F and 0x80 <= (op2 or 0) <= 0x8F)
            ):
                return True
    return False


def analyze_function(func_name: str, insns: list, ex_addrs: set, sym_addrs: dict, collect_candidates: bool, fail_next_mnems: Counter):
    if not insns:
        return {}, []

    thunk_start = sym_addrs.get("__indirect_thunk_start", 0)
    ret_thunk_addr = sym_addrs.get("__x86_return_thunk", 0)
    thunk_end = sym_addrs.get("__indirect_thunk_end", 0)
    entry_start = sym_addrs.get("__entry_text_start", 0)
    entry_end = sym_addrs.get("__entry_text_end", 0)

    func_start = insns[0][0]
    func_end = insns[-1][0] + len(insns[-1][1])

    in_entry_text = entry_start <= func_start < entry_end
    func_has_ex_table = any(a in ex_addrs for a, _, _, _ in insns)

    branch_targets = []
    func_has_indirect_jmp = False
    for addr, raw, mnem, asm in insns:
        tgt = get_rel_branch_target(raw, asm)
        if tgt is not None:
            branch_targets.append(tgt)
        if is_real_indirect_jump(raw, tgt, thunk_start, ret_thunk_addr, thunk_end):
            func_has_indirect_jmp = True

    branch_target_set = set(branch_targets)
    boost_info = [classify_boost(a, r, m, asm, ex_addrs, ret_thunk_addr) for a, r, m, asm in insns]

    stats = {
        "total_probeable": 0,
        "uno_nop5_total": 0,
        # Top-level Linux kprobe states
        "vanilla_jump_optimized": 0,          # Boosting OK + Jump-Opt OK (0 traps, 0xe9)
        "vanilla_boost_only": 0,              # Boosting OK + Jump-Opt FAIL (1 trap #BP + boost)
        "vanilla_non_boostable": 0,           # Boosting FAIL (1 trap emul or 2 traps #BP+#DB)
        # Breakdown of Non-boostable (Paper Table 2)
        "nb_rip_changing": 0,
        "nb_ex_table": 0,
        "nb_prefix_override": 0,
        "nb_grp2345_adhoc": 0,
        "nb_three_byte_or_2b": 0,
        "nb_other": 0,
        # Breakdown of Boost-Only (Jump-Opt failure reasons in opt.c)
        "jopt_fail_space_bb_jump_target": 0,  # <5B at func end OR branch target inside [p+1..p+4]
        "jopt_fail_space_next_nonboost": 0,   # <5B and next insn inside 5B window is non-boostable
        "jopt_fail_func_indirect_jmp": 0,     # Function contains a real indirect jump
        "jopt_fail_func_ex_table": 0,         # Function contains an __ex_table entry
        "jopt_fail_entry_text": 0,
        # Uno trapless total & rescue breakdown
        "uno_trapless_total": 0,
        "uno_rescued_non_boostable": 0,
        "uno_rescued_boost_only_nop_before": 0,
    }

    candidates = []
    n = len(insns)

    for i, (addr, raw, mnem, asm) in enumerate(insns):
        if raw == UNO_NOP5:
            stats["uno_nop5_total"] += 1
            continue
        # Skip trailing alignment padding (int3 / ud2 / generic nops)
        if mnem in ("int3", "ud2", "nop", "nopw", "nopl", "data16") or raw.startswith(b"\x66\x0f\x1f") or raw.startswith(b"\x0f\x1f"):
            continue

        stats["total_probeable"] += 1
        can_b, b_reason = boost_info[i]
        has_prev_nop5 = (i > 0 and insns[i - 1][1] == UNO_NOP5 and (addr - insns[i - 1][0] == 5))

        if not can_b:
            stats["vanilla_non_boostable"] += 1
            stats[f"nb_{b_reason}"] = stats.get(f"nb_{b_reason}", 0) + 1
            if has_prev_nop5:
                stats["uno_rescued_non_boostable"] += 1
                stats["uno_trapless_total"] += 1
            continue

        # Instruction IS boostable! Check Jump-Opt (opt.c can_optimize + copy_optimized_instructions)
        win_len = 0
        j = i
        next_nonboost_in_5b = False
        blocking_next_mnem = ""
        while win_len < JMP32_INSN_SIZE and j < n:
            if not boost_info[j][0]:
                next_nonboost_in_5b = True
                blocking_next_mnem = insns[j][2]
                break
            win_len += len(insns[j][1])
            j += 1
        end_too_short = (func_end - addr) < JMP32_INSN_SIZE or win_len < JMP32_INSN_SIZE and not next_nonboost_in_5b
        jump_into_5b = any((addr + 1) <= t <= (addr + 4) for t in branch_target_set)

        jopt_fail_reason = None
        if in_entry_text:
            jopt_fail_reason = "entry_text"
        elif end_too_short or jump_into_5b:
            jopt_fail_reason = "space_bb_jump_target"
        elif next_nonboost_in_5b:
            jopt_fail_reason = "space_next_nonboost"
            fail_next_mnems[blocking_next_mnem] += 1
        elif func_has_ex_table:
            jopt_fail_reason = "func_ex_table"
        elif func_has_indirect_jmp:
            jopt_fail_reason = "func_indirect_jmp"

        if jopt_fail_reason is None:
            stats["vanilla_jump_optimized"] += 1
            stats["uno_trapless_total"] += 1
            tier = "jump_optimized"
        else:
            stats["vanilla_boost_only"] += 1
            stats[f"jopt_fail_{jopt_fail_reason}"] += 1
            if has_prev_nop5:
                stats["uno_rescued_boost_only_nop_before"] += 1
                stats["uno_trapless_total"] += 1
            tier = f"boost_only_{jopt_fail_reason}"

        if collect_candidates and i > 0:
            next_asm = insns[i + 1][3] if i + 1 < n else "<FUNC_END>"
            candidates.append({
                "symbol": func_name,
                "offset_hex": f"0x{addr - func_start:x}",
                "probe_spec": f"{func_name}+0x{addr - func_start:x}",
                "addr": f"0x{addr:x}",
                "len": len(raw),
                "raw": raw.hex(" "),
                "asm": asm,
                "next_asm": next_asm,
                "tier": tier,
                "has_prev_nop5": has_prev_nop5,
                "func_has_ex_table": func_has_ex_table,
                "func_has_indirect_jmp": func_has_indirect_jmp,
                "jump_into_5b": jump_into_5b,
                "next_nonboost_in_5b": next_nonboost_in_5b,
            })

    return stats, candidates


def scan_kernel(mode: str, vmlinux: Path):
    print(f"[opt-limits] Scanning {mode}: {vmlinux}", flush=True)
    ex_addrs, sym_addrs, func_ranges = load_symbols_and_extable(vmlinux)

    proc = subprocess.Popen(
        ["objdump", "-d", "-j", ".text", str(vmlinux)],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        bufsize=1 << 20,
    )

    sym_re = re.compile(r"^([0-9a-f]+)\s+<([^>]+)>:")
    ins_re = re.compile(r"^\s*([0-9a-f]+):\t([0-9a-f ]+?)\s*\t(.+)$")
    cont_re = re.compile(r"^\s*([0-9a-f]+):\t([0-9a-f ]+)\s*$")

    totals = {}
    all_candidates = {}
    fail_next_mnems = Counter()
    cur_sym = ""
    cur_end = 0
    cur_insns = []

    def flush_func():
        if not cur_sym or not cur_insns or cur_sym.startswith("__cfi_"):
            return
        collect = cur_sym in TARGET_FUNCS
        st, cands = analyze_function(cur_sym, cur_insns, ex_addrs, sym_addrs, collect, fail_next_mnems)
        for k, v in st.items():
            totals[k] = totals.get(k, 0) + v
        if collect:
            all_candidates[cur_sym] = cands

    for line in proc.stdout:
        if line.endswith(">:\n"):
            m = sym_re.match(line)
            if m:
                flush_func()
                saddr = int(m.group(1), 16)
                cur_sym = m.group(2)
                cur_end = func_ranges.get(saddr, 0)
                cur_insns = []
            continue
        if cur_end == 0 or cur_sym.startswith("__cfi_"):
            continue
        m = ins_re.match(line)
        if m:
            addr = int(m.group(1), 16)
            if addr >= cur_end:
                continue
            raw = bytes.fromhex(m.group(2).strip())
            asm = m.group(3).strip()
            mnem = asm.split()[0]
            cur_insns.append([addr, raw, mnem, asm])
            continue
        mc = cont_re.match(line)
        if mc and cur_insns:
            addr = int(mc.group(1), 16)
            if addr >= cur_end:
                continue
            extra = bytes.fromhex(mc.group(2).strip())
            cur_insns[-1][1] = cur_insns[-1][1] + extra

    flush_func()
    proc.wait()

    tot = totals.get("total_probeable", 1)
    space_total = totals["jopt_fail_space_bb_jump_target"] + totals["jopt_fail_space_next_nonboost"]
    pct = {
        "vanilla_jump_optimized_pct": round(totals["vanilla_jump_optimized"] / tot * 100.0, 2),
        "vanilla_boost_only_pct": round(totals["vanilla_boost_only"] / tot * 100.0, 2),
        "vanilla_boost_only_space_pct": round(space_total / tot * 100.0, 2),
        "vanilla_boost_only_indirect_jmp_pct": round(totals["jopt_fail_func_indirect_jmp"] / tot * 100.0, 2),
        "vanilla_boost_only_ex_table_pct": round(totals["jopt_fail_func_ex_table"] / tot * 100.0, 2),
        "vanilla_non_boostable_pct": round(totals["vanilla_non_boostable"] / tot * 100.0, 2),
        "vanilla_unoptimized_total_pct": round(
            (totals["vanilla_boost_only"] + totals["vanilla_non_boostable"]) / tot * 100.0, 2
        ),
        "uno_trapless_pct": round(totals["uno_trapless_total"] / tot * 100.0, 2),
    }

    return {
        "mode": mode,
        "ex_table_entries": len(ex_addrs),
        "counts": totals,
        "percentages": pct,
        "top_blocking_next_mnems": fail_next_mnems.most_common(10),
    }, all_candidates


def main():
    work_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("/home/chia/VirtualFP")
    res_dir = work_dir / "results"
    ev_dir = res_dir / "evidence"
    ev_dir.mkdir(parents=True, exist_ok=True)

    summary = {"kernels": {}}
    cands_out = {}
    for mode in ("baseline-clang16", "uno"):
        vmlinux = work_dir / "build" / mode / "vmlinux"
        if not vmlinux.exists():
            continue
        res, cands = scan_kernel(mode, vmlinux)
        summary["kernels"][mode] = res
        cands_out[mode] = cands
        print(json.dumps(res, indent=2), flush=True)

    out_sum = res_dir / "linux_opt_limits_summary.json"
    out_sum.write_text(json.dumps(summary, indent=2) + "\n")
    print(f"Wrote {out_sum}")

    out_cands = ev_dir / "linux_opt_candidates.json"
    out_cands.write_text(json.dumps(cands_out, indent=2) + "\n")
    print(f"Wrote {out_cands}")


if __name__ == "__main__":
    main()
