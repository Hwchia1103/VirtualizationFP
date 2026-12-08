#!/usr/bin/env python3
"""
Analyze kernel .text trapless kprobe coverage (Paper Table 1 & Table 3 analogue)
and ELF/function code size metrics across baseline, baseline-clang16, and uno kernels.
"""

import json
import re
import subprocess
import sys
from pathlib import Path

UNO_NOP5 = "0f 1f 44 00 08"
VFS_FUNCS = {"do_sys_openat2", "do_filp_open", "path_openat", "getname_flags", "getname", "alloc_fd", "fd_install"}

# Non-boostable x86-64 mnemonic prefixes/families (RIP-modifying + system/exception/rep)
NON_BOOST_MNEMONICS = {
    "call", "callq", "jmp", "jmpq", "ljmp", "ret", "retq", "lret", "lretq",
    "syscall", "sysret", "sysretq", "iret", "iretq", "int", "int3", "into",
    "ud2", "hlt", "loop", "loope", "loopne", "jrcxz", "jecxz",
    "jo", "jno", "jb", "jnb", "jae", "jc", "jnc", "je", "jz", "jne", "jnz",
    "jbe", "jna", "ja", "jnbe", "js", "jns", "jp", "jpe", "jnp", "jpo",
    "jl", "jnge", "jge", "jnl", "jle", "jng", "jg", "jnle",
}

# x86 opcode bytes that Linux can_boost() marks non-boostable (group 2/3/4/5, rip-rel/branches, etc.)
NON_BOOST_OPCODES = {
    0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77,
    0x78, 0x79, 0x7a, 0x7b, 0x7c, 0x7d, 0x7e, 0x7f,
    0xc0, 0xc1, 0xc2, 0xc3, 0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf,
    0xd0, 0xd1, 0xd2, 0xd3,
    0xe0, 0xe1, 0xe2, 0xe3, 0xe8, 0xe9, 0xea, 0xeb,
    0xf6, 0xf7, 0xfe, 0xff,
}

PREFIX_BYTES = {0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65, 0x66, 0x67, 0xf0, 0xf2, 0xf3}


def first_opcode_byte(raw_hex_tokens):
    for tok in raw_hex_tokens:
        b = int(tok, 16)
        if b in PREFIX_BYTES or (0x40 <= b <= 0x4f):
            continue
        return b
    return None


def is_non_boostable(raw_hex_tokens, mnemonic, asm_full):
    if mnemonic in NON_BOOST_MNEMONICS:
        return True
    if mnemonic.startswith("rep"):
        return True
    # 3-byte opcodes (0f 38 / 0f 3a) or 0f 8x conditional jumps
    stripped = [int(t, 16) for t in raw_hex_tokens]
    i = 0
    while i < len(stripped) and (stripped[i] in PREFIX_BYTES or 0x40 <= stripped[i] <= 0x4f):
        i += 1
    if i >= len(stripped):
        return False
    op = stripped[i]
    if op in NON_BOOST_OPCODES:
        return True
    if op == 0x0f and i + 1 < len(stripped):
        op2 = stripped[i + 1]
        if op2 in (0x38, 0x3a) or (0x80 <= op2 <= 0x8f):
            return True
    # RIP-relative addressing is boostable in some cases, wait - Linux can_boost allows rip-rel only if not call/jmp
    return False


def get_elf_sizes(build_dir: Path):
    vmlinux = build_dir / "vmlinux"
    bzimage = build_dir / "arch/x86/boot/bzImage"
    out = subprocess.check_output(["size", str(vmlinux)], text=True).splitlines()
    parts = out[1].split()
    text_bytes = int(parts[0])
    data_bytes = int(parts[1])
    bss_bytes = int(parts[2])

    nm_out = subprocess.check_output(["nm", "-S", str(vmlinux)], text=True)
    func_sizes = {}
    targets = {"do_filp_open", "path_openat", "do_sys_openat2", "kprobe_bench_test_func"}
    for line in nm_out.splitlines():
        p = line.split()
        if len(p) >= 4 and p[3] in targets and p[3] not in func_sizes:
            func_sizes[p[3]] = int(p[1], 16)

    return {
        "vmlinux_text_bytes": text_bytes,
        "vmlinux_data_bytes": data_bytes,
        "vmlinux_bss_bytes": bss_bytes,
        "bzimage_bytes": bzimage.stat().st_size if bzimage.exists() else 0,
        "do_filp_open_bytes": func_sizes.get("do_filp_open", 0),
        "path_openat_bytes": func_sizes.get("path_openat", 0),
        "do_sys_openat2_bytes": func_sizes.get("do_sys_openat2", 0),
        "kprobe_bench_test_func_bytes": func_sizes.get("kprobe_bench_test_func", 0),
    }


def analyze_vmlinux(mode: str, build_dir: Path):
    vmlinux = build_dir / "vmlinux"
    print(f"[coverage] Scanning {mode}: {vmlinux}", flush=True)

    proc = subprocess.Popen(
        ["objdump", "-d", "-j", ".text", "--no-show-raw-insn" if False else "--prefix-addresses", str(vmlinux)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    proc.terminate()
    proc.wait()

    # Standard objdump -d -j .text gives `addr:\tbytes\tmnemonic args`
    proc = subprocess.Popen(
        ["objdump", "-d", "-j", ".text", str(vmlinux)],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        bufsize=1 << 20,
    )

    sym_re = re.compile(r'^[0-9a-f]+\s+<([^>]+)>:')
    ins_re = re.compile(r'^\s*([0-9a-f]+):\t([0-9a-f ]+?)\s*\t(.+)$')

    total_insns = 0
    uno_nop5_count = 0
    non_boost_total = 0
    non_boost_with_nop5 = 0
    call_total = 0
    call_with_nop5 = 0
    boostable_with_nop5 = 0  # BB-tail / non-jump-optimizable boostable insns padded by Uno

    vfs_stats = {
        "total_insns": 0,
        "uno_nop5_count": 0,
        "non_boost_total": 0,
        "non_boost_with_nop5": 0,
        "call_total": 0,
        "call_with_nop5": 0,
    }

    cur_sym = ""
    prev_was_uno_nop5 = False
    prev_addr = -1

    for line in proc.stdout:
        if line.endswith(">:\n"):
            m = sym_re.match(line)
            if m:
                cur_sym = m.group(1)
                prev_was_uno_nop5 = False
                prev_addr = -1
            continue

        m = ins_re.match(line)
        if not m:
            continue

        addr = int(m.group(1), 16)
        raw_str = m.group(2).strip()
        asm = m.group(3).strip()
        mnemonic = asm.split()[0]

        # Skip pure alignment padding (int3 / ud2 / generic nop) from probe-able denominator,
        # EXCEPT track Uno's signature 5-byte NOP (0f 1f 44 00 08)
        if raw_str == UNO_NOP5:
            uno_nop5_count += 1
            if cur_sym in VFS_FUNCS:
                vfs_stats["uno_nop5_count"] += 1
            prev_was_uno_nop5 = True
            prev_addr = addr
            continue

        # Also handle cs-prefixed 6-byte variant if present, or skip alignment nops/int3
        if mnemonic in ("int3", "nop", "nopw", "nopl", "data16") or raw_str.startswith("66 0f 1f") or raw_str.startswith("0f 1f"):
            prev_was_uno_nop5 = False
            prev_addr = addr
            continue

        has_prec_nop5 = prev_was_uno_nop5 and (addr - prev_addr == 5)
        prev_was_uno_nop5 = False
        prev_addr = addr

        raw_tokens = raw_str.split()
        total_insns += 1
        in_vfs = cur_sym in VFS_FUNCS
        if in_vfs:
            vfs_stats["total_insns"] += 1

        nb = is_non_boostable(raw_tokens, mnemonic, asm)
        is_call = mnemonic in ("call", "callq")

        if is_call:
            call_total += 1
            if has_prec_nop5:
                call_with_nop5 += 1
            if in_vfs:
                vfs_stats["call_total"] += 1
                if has_prec_nop5:
                    vfs_stats["call_with_nop5"] += 1

        if nb:
            non_boost_total += 1
            if has_prec_nop5:
                non_boost_with_nop5 += 1
            if in_vfs:
                vfs_stats["non_boost_total"] += 1
                if has_prec_nop5:
                    vfs_stats["non_boost_with_nop5"] += 1
        elif has_prec_nop5:
            boostable_with_nop5 += 1

    proc.wait()

    # Estimate vanilla vs Uno trapless coverage:
    # Vanilla can only jump-optimize boostable insns (excluding ~6.7% BB-tail non-jump-opt);
    # Uno makes non_boost_with_nop5 + boostable_with_nop5 trapless as well.
    boostable_total = total_insns - non_boost_total
    vanilla_boostable_pct = (boostable_total / total_insns * 100.0) if total_insns else 0.0
    uno_covered_total = boostable_total + non_boost_with_nop5
    uno_covered_pct = (uno_covered_total / total_insns * 100.0) if total_insns else 0.0
    non_boost_rescued_pct = (non_boost_with_nop5 / non_boost_total * 100.0) if non_boost_total else 0.0
    call_rescued_pct = (call_with_nop5 / call_total * 100.0) if call_total else 0.0

    vfs_nb_rescued = (
        vfs_stats["non_boost_with_nop5"] / vfs_stats["non_boost_total"] * 100.0
        if vfs_stats["non_boost_total"] else 0.0
    )
    vfs_call_rescued = (
        vfs_stats["call_with_nop5"] / vfs_stats["call_total"] * 100.0
        if vfs_stats["call_total"] else 0.0
    )

    result = {
        "mode": mode,
        "elf_sizes": get_elf_sizes(build_dir),
        "full_text": {
            "total_insns": total_insns,
            "uno_nop5_inserted": uno_nop5_count,
            "boostable_insns": boostable_total,
            "non_boostable_insns": non_boost_total,
            "non_boostable_pct": round(non_boost_total / total_insns * 100.0, 2) if total_insns else 0.0,
            "non_boostable_with_nop5": non_boost_with_nop5,
            "non_boostable_rescued_pct": round(non_boost_rescued_pct, 2),
            "boostable_bb_tail_with_nop5": boostable_with_nop5,
            "call_insns": call_total,
            "call_with_nop5": call_with_nop5,
            "call_rescued_pct": round(call_rescued_pct, 2),
            "boostable_coverage_pct": round(vanilla_boostable_pct, 2),
            "uno_trapless_coverage_pct": round(uno_covered_pct, 2),
        },
        "vfs_openat_funcs": {
            **vfs_stats,
            "non_boostable_rescued_pct": round(vfs_nb_rescued, 2),
            "call_rescued_pct": round(vfs_call_rescued, 2),
        },
    }
    print(json.dumps(result, indent=2), flush=True)
    return result


def main():
    work_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("/home/chia/VirtualFP")
    build_root = work_dir / "build"
    res_dir = work_dir / "results"
    res_dir.mkdir(parents=True, exist_ok=True)

    summary = {"kernels": {}}
    for mode in ("baseline", "baseline-clang16", "uno"):
        bdir = build_root / mode
        if (bdir / "vmlinux").exists():
            summary["kernels"][mode] = analyze_vmlinux(mode, bdir)

    out_cov = res_dir / "kprobe_coverage_summary.json"
    out_cov.write_text(json.dumps(summary, indent=2) + "\n")
    print(f"Wrote {out_cov}")

    # Also refresh kernel_size_summary.json with 2-way or 3-way metrics
    if "baseline" in summary["kernels"] and "uno" in summary["kernels"]:
        b = summary["kernels"]["baseline"]["elf_sizes"]
        u = summary["kernels"]["uno"]["elf_sizes"]
        c16 = summary["kernels"].get("baseline-clang16", {}).get("elf_sizes")
        ksum = {
            "source": "Measured from build/*/vmlinux and bzImage via GNU size, nm -S, and stat",
            "baseline_compiler": "Ubuntu clang 18.1.3 (CONFIG_KPROBES_NOP_OPT=n)",
            "baseline_clang16_compiler": "Unmodified Ubuntu clang 16.0.6 (CONFIG_KPROBES_NOP_OPT=n)" if c16 else None,
            "uno_compiler": "Modified clang 16.0.5 with X86KprobeOpt (CONFIG_KPROBES_NOP_OPT=y)",
            "metrics": {},
        }
        defs = [
            ("do_filp_open_bytes", "do_filp_open()\nfunction", "B"),
            ("path_openat_bytes", "path_openat()\nfunction", "B"),
            ("do_sys_openat2_bytes", "do_sys_openat2()\nfunction", "B"),
            ("vmlinux_text_bytes", "vmlinux\ntext (size)", "MB"),
            ("bzimage_bytes", "Compressed\nbzImage", "MB"),
        ]
        for key, label, unit in defs:
            entry = {
                "label": label,
                "baseline": b[key],
                "uno": u[key],
                "unit": unit,
            }
            if c16:
                entry["baseline_clang16"] = c16[key]
            ksum["metrics"][key] = entry
        out_sz = res_dir / "kernel_size_summary.json"
        out_sz.write_text(json.dumps(ksum, indent=2) + "\n")
        print(f"Wrote {out_sz}")


if __name__ == "__main__":
    main()
