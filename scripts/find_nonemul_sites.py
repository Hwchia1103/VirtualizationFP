#!/usr/bin/env python3
"""
Locate and verify non-boostable, non-emulatable (double-trap #BP + #DB on Baseline,
5-byte NOP-opt on Uno) kprobe sites along three syscalls:
  1. getpid  (~200 ns): 2 sites in __task_pid_nr_ns (shl 0xc1)
  2. read    (~410 ns): 5 sites in __x64_sys_pread64, vfs_read, shmem_file_read_iter (0xf6 / 0xc1)
  3. openat (~4100 ns): 5 sites in do_sys_openat2, build_open_flags, alloc_fd (0xf6 / 0xf7 / 0xc1)

Outputs results/evidence/nonemul_sites_<mode>.json for each kernel mode.
"""

import json
import re
import subprocess
import sys
from pathlib import Path

UNO_NOP5 = "0f 1f 44 00 08"
PREFIXES = {0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65, 0x66, 0x67, 0xf0, 0xf2, 0xf3}
NON_EMUL_OPCODES = {0xc0, 0xc1, 0xd0, 0xd1, 0xd2, 0xd3, 0xf6, 0xf7, 0xfe}

# Each spec: (symbol, mnemonic_prefix, operand_substring, description)
SYSCALL_SPECS = {
    "getpid": [
        ("__task_pid_nr_ns", "shl", "$0x4,%rcx", "ns->level * sizeof(upid)"),
        ("__task_pid_nr_ns", "shl", "$0x4,%rax", "pid->numbers[level] offset"),
    ],
    "read": [
        ("__x64_sys_pread64", "testb", "$0x8,0x7c(", "FMODE_PREAD check"),
        ("__x64_sys_pread64", "test", "$0x1,%r13b", "FDPUT_FPUT check"),
        ("vfs_read", "testb", "$0x4,0x7f(", "FMODE_NONOTIFY check"),
        ("shmem_file_read_iter", "sar", "$0xc,%r12", "ppos >> PAGE_SHIFT"),
        ("shmem_file_read_iter", "sar", "$0xc,%rax", "i_size >> PAGE_SHIFT"),
    ],
    "openat": [
        ("do_sys_openat2", "testb", "$0x4,0x7f(", "FMODE_NONOTIFY check"),
        ("build_open_flags", "test", "$0x400040,", "O_CREAT|__O_TMPFILE check"),
        ("build_open_flags", "shr", "$0xd,", "O_NOATIME/lookup_flags shift"),
        ("alloc_fd", "shr", "$0x6,%eax", "__set_open_fd word index"),
        ("alloc_fd", "testl", "$0x80000,", "O_CLOEXEC flag check"),
    ],
}


def first_opcode(raw_str: str) -> int:
    bs = [int(x, 16) for x in raw_str.split()]
    i = 0
    while i < len(bs) and (bs[i] in PREFIXES or 0x40 <= bs[i] <= 0x4f):
        i += 1
    return bs[i] if i < len(bs) else -1


def disasm_symbol(vmlinux: Path, symbol: str):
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
        raise RuntimeError(f"Symbol {symbol} not found in {vmlinux}")
    return sym_addr, insns


def find_site(cache: dict, vmlinux: Path, symbol: str, mnem: str, op_sub: str, desc: str):
    key = (str(vmlinux), symbol)
    if key not in cache:
        cache[key] = disasm_symbol(vmlinux, symbol)
    sym_addr, insns = cache[key]

    for idx, (addr, raw, asm) in enumerate(insns):
        parts = asm.split(None, 1)
        m = parts[0] if parts else ""
        ops = parts[1].strip() if len(parts) > 1 else ""
        if m == mnem and op_sub in ops:
            op_byte = first_opcode(raw)
            if op_byte not in NON_EMUL_OPCODES:
                continue
            prev = insns[idx - 1] if idx > 0 else (0, "", "")
            has_nop5 = (prev[1].lower() == UNO_NOP5) and (addr - prev[0] == 5)
            offset = addr - sym_addr
            return {
                "symbol": symbol,
                "description": desc,
                "symbol_addr": f"0x{sym_addr:x}",
                "probe_addr": f"0x{addr:x}",
                "offset_dec": offset,
                "offset_hex": f"0x{offset:x}",
                "probe_spec": f"{symbol}+0x{offset:x}",
                "opcode_hex": f"0x{op_byte:02x}",
                "probe_bytes": raw,
                "probe_insn": asm,
                "prev_addr": f"0x{prev[0]:x}",
                "prev_bytes": prev[1],
                "prev_insn": prev[2],
                "has_uno_nop5": has_nop5,
            }

    # Fallback: relax register name for clang-18 register allocation differences
    op_imm = op_sub.split(",")[0]
    for idx, (addr, raw, asm) in enumerate(insns):
        parts = asm.split(None, 1)
        m = parts[0] if parts else ""
        ops = parts[1].strip() if len(parts) > 1 else ""
        if m == mnem and op_imm in ops:
            op_byte = first_opcode(raw)
            if op_byte not in NON_EMUL_OPCODES:
                continue
            prev = insns[idx - 1] if idx > 0 else (0, "", "")
            has_nop5 = (prev[1].lower() == UNO_NOP5) and (addr - prev[0] == 5)
            offset = addr - sym_addr
            return {
                "symbol": symbol,
                "description": desc,
                "symbol_addr": f"0x{sym_addr:x}",
                "probe_addr": f"0x{addr:x}",
                "offset_dec": offset,
                "offset_hex": f"0x{offset:x}",
                "probe_spec": f"{symbol}+0x{offset:x}",
                "opcode_hex": f"0x{op_byte:02x}",
                "probe_bytes": raw,
                "probe_insn": asm,
                "prev_addr": f"0x{prev[0]:x}",
                "prev_bytes": prev[1],
                "prev_insn": prev[2],
                "has_uno_nop5": has_nop5,
            }

    raise RuntimeError(f"Site ({symbol}, {mnem}, {op_sub}) not found in {vmlinux}")


def main():
    work_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("/home/chia/VirtualFP")
    ev_dir = work_dir / "results/evidence"
    ev_dir.mkdir(parents=True, exist_ok=True)
    modes = sys.argv[2:] if len(sys.argv) > 2 else ["baseline", "baseline-clang16", "uno"]

    cache = {}
    for mode in modes:
        vmlinux = work_dir / "build" / mode / "vmlinux"
        if not vmlinux.exists():
            print(f"[find_nonemul] Skipping {mode} (missing {vmlinux})")
            continue
        out = {"mode": mode, "syscalls": {}}
        print(f"=== {mode} ===")
        for sc, specs in SYSCALL_SPECS.items():
            sites = []
            for sym, mnem, op_sub, desc in specs:
                site = find_site(cache, vmlinux, sym, mnem, op_sub, desc)
                sites.append(site)
                print(
                    f"  [{sc:<6}] {site['probe_spec']:<28} op={site['opcode_hex']} "
                    f"nop5={str(site['has_uno_nop5']):<5} | {site['probe_insn']}"
                )
            out["syscalls"][sc] = sites

        out_path = ev_dir / f"nonemul_sites_{mode}.json"
        out_path.write_text(json.dumps(out, indent=2) + "\n")
        print(f"[find_nonemul] wrote {out_path}\n")


if __name__ == "__main__":
    main()
