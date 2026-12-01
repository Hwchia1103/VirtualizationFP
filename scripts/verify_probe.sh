#!/usr/bin/env bash
set -euo pipefail

# Disassemble candidate symbol (default: do_filp_open) in both baseline and uno vmlinux,
# find the exact symbol+offset of the first `call path_openat`, and check for the 5-byte
# Uno NOP (0f 1f 44 00 08) immediately preceding it.

WORK_DIR="${WORK_DIR:-/work}"
SYMBOL="${1:-do_filp_open}"
TARGET_CALLEE="${2:-path_openat}"

OUT_DIR="$WORK_DIR/results/evidence"
mkdir -p "$OUT_DIR"

inspect_vmlinux() {
    local mode="$1"
    local vmlinux="$WORK_DIR/build/$mode/vmlinux"
    local dis_out="$OUT_DIR/disasm_${mode}_${SYMBOL}.txt"

    if [ ! -f "$vmlinux" ]; then
        echo "ERROR: $vmlinux not found" >&2
        exit 1
    fi

    echo "=== Disassembling $SYMBOL in $mode ($vmlinux) ==="
    llvm-objdump -d --disassemble-symbols="$SYMBOL" "$vmlinux" > "$dis_out"
    head -n 60 "$dis_out"

    # Extract function start address and first call to TARGET_CALLEE
    python3 - "$dis_out" "$SYMBOL" "$TARGET_CALLEE" "$mode" "$OUT_DIR/probe_point_${mode}.json" <<'PY'
import json, re, sys

dis_path, sym, callee, mode, out_json = sys.argv[1:6]
lines = open(dis_path).read().splitlines()

sym_addr = None
insns = []
for line in lines:
    m_sym = re.match(r'^([0-9a-f]+)\s+<([^>]+)>:', line)
    if m_sym and m_sym.group(2) == sym:
        sym_addr = int(m_sym.group(1), 16)
        continue
    m_ins = re.match(r'^\s*([0-9a-f]+):\s+([0-9a-f ]+?)\s{2,}(.+)$', line)
    if m_ins:
        addr = int(m_ins.group(1), 16)
        raw = m_ins.group(2).strip()
        asm = m_ins.group(3).strip()
        insns.append((addr, raw, asm))

if sym_addr is None:
    print(f"ERROR: symbol {sym} not found in {dis_path}", file=sys.stderr)
    sys.exit(1)

match_idx = None
for i, (addr, raw, asm) in enumerate(insns):
    if "call" in asm and f"<{callee}>" in asm:
        match_idx = i
        break

if match_idx is None:
    print(f"ERROR: call <{callee}> not found in {sym}", file=sys.stderr)
    sys.exit(1)

addr, raw, asm = insns[match_idx]
offset = addr - sym_addr
prev = insns[match_idx - 1] if match_idx > 0 else (0, "", "")
has_uno_nop5 = (prev[1].lower() == "0f 1f 44 00 08") and (addr - prev[0] == 5)

info = {
    "mode": mode,
    "symbol": sym,
    "symbol_addr": f"0x{sym_addr:x}",
    "probe_addr": f"0x{addr:x}",
    "offset_dec": offset,
    "offset_hex": f"0x{offset:x}",
    "probe_bytes": raw,
    "probe_insn": asm,
    "prev_addr": f"0x{prev[0]:x}",
    "prev_bytes": prev[1],
    "prev_insn": prev[2],
    "has_uno_nop5": has_uno_nop5,
}
open(out_json, "w").write(json.dumps(info, indent=2) + "\n")
print(json.dumps(info, indent=2))
PY
}

inspect_vmlinux baseline
inspect_vmlinux uno
