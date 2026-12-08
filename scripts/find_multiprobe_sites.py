#!/usr/bin/env python3
"""
Find and verify 5 non-boostable callq (0xe8) probe sites along the openat() kernel path
for each available kernel (baseline, baseline-clang16, uno).

Probes (each executed exactly once per successful openat()):
  1. do_filp_open   -> call path_openat
  2. do_sys_openat2 -> call build_open_flags
  3. do_sys_openat2 -> call getname
  4. do_sys_openat2 -> call get_unused_fd_flags
  5. do_sys_openat2 -> call do_filp_open
"""

import json
import re
import subprocess
import sys
from pathlib import Path

PROBE_SPECS = [
    ("do_filp_open", "path_openat"),
    ("do_sys_openat2", "build_open_flags"),
    ("do_sys_openat2", "getname"),
    ("do_sys_openat2", "get_unused_fd_flags"),
    ("do_sys_openat2", "do_filp_open"),
]


def inspect_call(vmlinux: Path, symbol: str, callee: str):
    out = subprocess.check_output(
        ["objdump", "-d", f"--disassemble={symbol}", str(vmlinux)],
        text=True,
    )
    sym_addr = None
    insns = []
    for line in out.splitlines():
        m_sym = re.match(r'^([0-9a-f]+)\s+<([^>]+)>:', line)
        if m_sym and m_sym.group(2) == symbol:
            sym_addr = int(m_sym.group(1), 16)
            continue
        m_ins = re.match(r'^\s*([0-9a-f]+):\t([0-9a-f ]+?)\s*\t(.+)$', line)
        if m_ins:
            insns.append((int(m_ins.group(1), 16), m_ins.group(2).strip(), m_ins.group(3).strip()))

    if sym_addr is None:
        raise RuntimeError(f"Symbol {symbol} not found in {vmlinux}")

    for idx, (addr, raw, asm) in enumerate(insns):
        if asm.startswith("call") and f"<{callee}>" in asm:
            offset = addr - sym_addr
            prev = insns[idx - 1] if idx > 0 else (0, "", "")
            has_nop5 = (prev[1].lower() == "0f 1f 44 00 08") and (addr - prev[0] == 5)
            return {
                "symbol": symbol,
                "callee": callee,
                "symbol_addr": f"0x{sym_addr:x}",
                "probe_addr": f"0x{addr:x}",
                "offset_dec": offset,
                "offset_hex": f"0x{offset:x}",
                "probe_spec": f"{symbol}+0x{offset:x}",
                "probe_bytes": raw,
                "probe_insn": asm,
                "prev_addr": f"0x{prev[0]:x}",
                "prev_bytes": prev[1],
                "prev_insn": prev[2],
                "has_uno_nop5": has_nop5,
            }

    raise RuntimeError(f"call <{callee}> not found in {symbol} ({vmlinux})")


def main():
    work_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("/home/chia/VirtualFP")
    ev_dir = work_dir / "results/evidence"
    ev_dir.mkdir(parents=True, exist_ok=True)

    modes = sys.argv[2:] if len(sys.argv) > 2 else ["baseline", "baseline-clang16", "uno"]
    for mode in modes:
        vmlinux = work_dir / "build" / mode / "vmlinux"
        if not vmlinux.exists():
            print(f"[find_multiprobe] Skipping {mode} ({vmlinux} not found)")
            continue

        sites = [inspect_call(vmlinux, sym, callee) for sym, callee in PROBE_SPECS]
        out_multi = ev_dir / f"multiprobe_sites_{mode}.json"
        out_multi.write_text(json.dumps({"mode": mode, "sites": sites}, indent=2) + "\n")
        print(f"[find_multiprobe] {mode}: wrote {out_multi}")
        for i, s in enumerate(sites, 1):
            print(f"  #{i} {s['probe_spec']} ({s['callee']}) has_uno_nop5={s['has_uno_nop5']} prev='{s['prev_bytes']}'")

        # Also write single probe_point_<mode>.json (first site = do_filp_open -> path_openat)
        p0 = dict(sites[0])
        p0["mode"] = mode
        out_single = ev_dir / f"probe_point_{mode}.json"
        out_single.write_text(json.dumps(p0, indent=2) + "\n")


if __name__ == "__main__":
    main()
