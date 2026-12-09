#!/usr/bin/env python3
"""
Extract the three mid-function `call path_openat` branch sites inside `do_filp_open`:
  1. rcu_fast     : path_openat(&nd, op, flags | LOOKUP_RCU)
  2. ref_fallback : if (filp == ERR_PTR(-ECHILD)) path_openat(&nd, op, flags)
  3. estale_retry : if (filp == ERR_PTR(-ESTALE)) path_openat(&nd, op, flags | LOOKUP_REVAL)

Outputs results/evidence/midfunc_sites_<mode>.json.
"""

import json
import re
import subprocess
import sys
from pathlib import Path

UNO_NOP5 = "0f 1f 44 00 08"
NAMES = ["rcu_fast", "ref_fallback", "estale_retry"]


def find_call(vmlinux: Path, symbol: str, callee: str, occurrence: int = 0):
    out = subprocess.check_output(
        ["objdump", "-d", f"--disassemble={symbol}", str(vmlinux)],
        text=True,
    )
    sym_addr = None
    insns = []
    for line in out.splitlines():
        m_sym = re.match(r"^([0-9a-f]+)\s+<([^>]+)>:", line)
        if m_sym and m_sym.group(2) == symbol:
            sym_addr = int(m_sym.group(1), 16)
            continue
        m_ins = re.match(r"^\s*([0-9a-f]+):\t([0-9a-f ]+?)\s*\t(.+)$", line)
        if m_ins:
            insns.append((int(m_ins.group(1), 16), m_ins.group(2).strip(), m_ins.group(3).strip()))

    if sym_addr is None:
        raise RuntimeError(f"{symbol} not found in {vmlinux}")

    matches = []
    for idx, (addr, raw, asm) in enumerate(insns):
        if asm.startswith("call") and f"<{callee}>" in asm:
            prev = insns[idx - 1] if idx > 0 else (0, "", "")
            has_nop5 = (prev[1].lower() == UNO_NOP5) and (addr - prev[0] == 5)
            offset = addr - sym_addr
            matches.append({
                "symbol": symbol,
                "callee": callee,
                "offset_hex": f"0x{offset:x}",
                "probe_spec": f"{symbol}+0x{offset:x}",
                "probe_addr": f"0x{addr:x}",
                "probe_bytes": raw,
                "probe_insn": asm,
                "prev_bytes": prev[1],
                "has_uno_nop5": has_nop5,
            })

    if occurrence >= len(matches):
        raise RuntimeError(f"Expected occurrence {occurrence} of call <{callee}> in {symbol} ({vmlinux})")
    return matches[occurrence]


def find_insn(vmlinux: Path, symbol: str, raw_prefix: str):
    out = subprocess.check_output(
        ["objdump", "-d", f"--disassemble={symbol}", str(vmlinux)],
        text=True,
    )
    sym_addr = None
    insns = []
    for line in out.splitlines():
        m_sym = re.match(r"^([0-9a-f]+)\s+<([^>]+)>:", line)
        if m_sym and m_sym.group(2) == symbol:
            sym_addr = int(m_sym.group(1), 16)
            continue
        m_ins = re.match(r"^\s*([0-9a-f]+):\t([0-9a-f ]+?)\s*\t(.+)$", line)
        if m_ins:
            insns.append((int(m_ins.group(1), 16), m_ins.group(2).strip(), m_ins.group(3).strip()))

    if sym_addr is None:
        raise RuntimeError(f"{symbol} not found in {vmlinux}")

    for idx, (addr, raw, asm) in enumerate(insns):
        if raw.lower().startswith(raw_prefix.lower()):
            prev = insns[idx - 1] if idx > 0 else (0, "", "")
            has_nop5 = (prev[1].lower() == UNO_NOP5) and (addr - prev[0] == 5)
            offset = addr - sym_addr
            return {
                "symbol": symbol,
                "callee": "rcu_to_ref_unlazy",
                "offset_hex": f"0x{offset:x}",
                "probe_spec": f"{symbol}+0x{offset:x}",
                "probe_addr": f"0x{addr:x}",
                "probe_bytes": raw,
                "probe_insn": asm,
                "prev_bytes": prev[1],
                "has_uno_nop5": has_nop5,
            }
    raise RuntimeError(f"Instruction {raw_prefix} not found in {symbol} ({vmlinux})")


def main():
    work_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("/home/chia/VirtualFP")
    ev_dir = work_dir / "results/evidence"
    ev_dir.mkdir(parents=True, exist_ok=True)
    modes = sys.argv[2:] if len(sys.argv) > 2 else ["baseline-clang16", "uno", "baseline"]

    for mode in modes:
        vm = work_dir / "build" / mode / "vmlinux"
        if not vm.exists():
            continue
        branches = {
            "rcu_fast": find_call(vm, "do_filp_open", "path_openat", 0),
            "ref_unlazy": find_call(vm, "path_openat", "try_to_unlazy", 0),
            "ref_fallback": find_call(vm, "do_filp_open", "path_openat", 1),
            "estale_retry": find_call(vm, "do_filp_open", "path_openat", 2),
        }
        out = {"mode": mode, "nd_name_offset": "0xc8", "branches": branches}
        out_path = ev_dir / f"midfunc_sites_{mode}.json"
        out_path.write_text(json.dumps(out, indent=2) + "\n")
        print(f"=== {mode} ===")
        for bname, c in branches.items():
            print(f"  {bname:<14} {c['probe_spec']:<24} nop5={str(c['has_uno_nop5']):<5} | {c['probe_insn']}")


if __name__ == "__main__":
    main()
