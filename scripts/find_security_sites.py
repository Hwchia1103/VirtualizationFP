#!/usr/bin/env python3
"""
Locate 20 verified mid-function runtime security kprobe sites spanning 5 container
security domains across baseline-clang16 and uno kernels:
  Domain 0 (FILE_OPEN, 6 probes): do_filp_open (filename inspect) + 5 non-emul openat probes
  Domain 1 (FILE_IO,   6 probes): 5 non-emul pread/vfs_read/shmem probes + vfs_write
  Domain 2 (EXECVE,    2 probes): bprm_execve (2 non-emul probes)
  Domain 3 (PRIVILEGE, 2 probes): commit_creds + prepare_creds
  Domain 4 (ESCAPE,    4 probes): path_mount (2) + ksys_unshare (1) + ptrace_attach (1)

Outputs results/evidence/security_sites_<mode>.json.
"""

import json
import re
import subprocess
import sys
from pathlib import Path

UNO_NOP5 = "0f 1f 44 00 08"
PREFIXES = {0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65, 0x66, 0x67, 0xf0, 0xf2, 0xf3}
NON_EMUL = {0xc0, 0xc1, 0xd0, 0xd1, 0xd2, 0xd3, 0xf6, 0xf7, 0xfe}

# (rule_id, domain, kind, symbol, match_type, match_val, desc)
# kind: "open_inspect" | "audit_alert" | "silent_filter"
RULES = [
    # Domain 0: FILE_OPEN (6)
    (0,  "FILE_OPEN", "open_inspect",  "do_filp_open",         "call",  "path_openat",         "Sensitive file path inspect"),
    (1,  "FILE_OPEN", "silent_filter", "do_sys_openat2",       "insn",  ("testb", "$0x4,0x7f("), "openat FMODE_NONOTIFY"),
    (2,  "FILE_OPEN", "silent_filter", "build_open_flags",     "insn",  ("test",  "$0x400040,"), "openat O_CREAT flag audit"),
    (3,  "FILE_OPEN", "silent_filter", "build_open_flags",     "insn",  ("shr",   "$0xd,"),      "openat lookup flags audit"),
    (4,  "FILE_OPEN", "silent_filter", "alloc_fd",             "insn",  ("shr",   "$0x6,%eax"),  "openat fd table audit"),
    (5,  "FILE_OPEN", "silent_filter", "alloc_fd",             "insn",  ("testl", "$0x80000,"),  "openat O_CLOEXEC audit"),
    # Domain 1: FILE_IO (6)
    (6,  "FILE_IO",   "silent_filter", "__x64_sys_pread64",    "insn",  ("testb", "$0x8,0x7c("), "pread64 FMODE_PREAD check"),
    (7,  "FILE_IO",   "silent_filter", "__x64_sys_pread64",    "insn",  ("test",  "$0x1,%r13b"), "pread64 fdput check"),
    (8,  "FILE_IO",   "silent_filter", "vfs_read",             "insn",  ("testb", "$0x4,0x7f("), "vfs_read nonotify check"),
    (9,  "FILE_IO",   "silent_filter", "shmem_file_read_iter", "insn",  ("sar",   "$0xc,%r12"),  "tmpfs read page index"),
    (10, "FILE_IO",   "silent_filter", "shmem_file_read_iter", "insn",  ("sar",   "$0xc,%rax"),  "tmpfs read size check"),
    (11, "FILE_IO",   "silent_filter", "vfs_write",            "insn",  ("testb", "$0x4,0x7f("), "vfs_write nonotify check"),
    # Domain 2: EXECVE (2)
    (12, "EXECVE",    "audit_alert",   "bprm_execve",          "insn",  ("testq", "$0x1,0x4d0("), "execve bprm start alert"),
    (13, "EXECVE",    "silent_filter", "bprm_execve",          "insn",  ("testb", "$0x8,0x28("),  "execve bprm flags audit"),
    # Domain 3: PRIVILEGE (2)
    (14, "PRIVILEGE", "audit_alert",   "commit_creds",         "insn",  ("not",   "%rax"),       "commit_creds privilege transition"),
    (15, "PRIVILEGE", "silent_filter", "prepare_creds",        "call",  "kmem_cache_alloc",      "prepare_creds allocation"),
    # Domain 4: ESCAPE (4)
    (16, "ESCAPE",    "audit_alert",   "path_mount",           "insn",  ("test",  "$0x40,"),     "container mount escape attempt"),
    (17, "ESCAPE",    "silent_filter", "path_mount",           "insn",  ("shr",   "$0x5,"),      "mount flags decode"),
    (18, "ESCAPE",    "audit_alert",   "ksys_unshare",         "insn",  ("test",  "$0x10000000,"), "namespace unshare escape attempt"),
    (19, "ESCAPE",    "audit_alert",   "ptrace_attach",        "insn",  ("test",  "$0xffffffffffefff00,"), "ptrace container injection"),
]


def first_opcode(raw_str: str) -> int:
    bs = [int(x, 16) for x in raw_str.split()]
    i = 0
    while i < len(bs) and (bs[i] in PREFIXES or 0x40 <= bs[i] <= 0x4f):
        i += 1
    return bs[i] if i < len(bs) else -1


def disasm(cache: dict, vmlinux: Path, sym: str):
    k = (str(vmlinux), sym)
    if k not in cache:
        out = subprocess.check_output(["objdump", "-d", f"--disassemble={sym}", str(vmlinux)], text=True)
        sym_addr = None
        insns = []
        for l in out.splitlines():
            m = re.match(r"^([0-9a-f]+)\s+<([^>]+)>:", l)
            if m and m.group(2) == sym:
                sym_addr = int(m.group(1), 16)
                continue
            m2 = re.match(r"^\s*([0-9a-f]+):\t([0-9a-f ]+?)\s*\t(.+)$", l)
            if m2:
                insns.append((int(m2.group(1), 16), m2.group(2).strip(), m2.group(3).strip()))
        if sym_addr is None:
            raise RuntimeError(f"Symbol {sym} not found in {vmlinux}")
        cache[k] = (sym_addr, insns)
    return cache[k]


def locate(cache, vmlinux, spec):
    rid, dom, kind, sym, mtype, mval, desc = spec
    sym_addr, insns = disasm(cache, vmlinux, sym)
    for idx, (addr, raw, asm) in enumerate(insns):
        matched = False
        if mtype == "call":
            matched = asm.startswith("call") and f"<{mval}>" in asm
        else:
            mnem, opsub = mval
            parts = asm.split(None, 1)
            m = parts[0] if parts else ""
            ops = parts[1].strip() if len(parts) > 1 else ""
            if m == mnem and opsub in ops and first_opcode(raw) in NON_EMUL:
                matched = True
        if matched:
            prev = insns[idx - 1] if idx > 0 else (0, "", "")
            nop5 = (prev[1].lower() == UNO_NOP5) and (addr - prev[0] == 5)
            off = addr - sym_addr
            return {
                "rule_id": rid,
                "domain": dom,
                "kind": kind,
                "symbol": sym,
                "offset_hex": f"0x{off:x}",
                "probe_spec": f"{sym}+0x{off:x}",
                "opcode_hex": f"0x{first_opcode(raw):02x}",
                "probe_insn": asm,
                "has_uno_nop5": nop5,
                "description": desc,
            }
    raise RuntimeError(f"Rule {rid} ({sym}, {mtype}, {mval}) not found in {vmlinux}")


def main():
    work = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("/home/chia/VirtualFP")
    ev = work / "results/evidence"
    ev.mkdir(parents=True, exist_ok=True)
    modes = sys.argv[2:] if len(sys.argv) > 2 else ["baseline-clang16", "uno"]
    cache = {}
    for mode in modes:
        vm = work / "build" / mode / "vmlinux"
        if not vm.exists():
            continue
        found = [locate(cache, vm, s) for s in RULES]
        out_path = ev / f"security_sites_{mode}.json"
        out_path.write_text(json.dumps({"mode": mode, "num_rules": len(found), "rules": found}, indent=2) + "\n")
        nop_cnt = sum(1 for r in found if r["has_uno_nop5"])
        print(f"=== {mode}: {len(found)} security rules (uno_nop5={nop_cnt}/{len(found)}) ===")
        for r in found:
            print(f"  #{r['rule_id']:02d} [{r['domain']:<9}] {r['probe_spec']:<28} op={r['opcode_hex']} nop5={str(r['has_uno_nop5']):<5} | {r['description']}")


if __name__ == "__main__":
    main()
