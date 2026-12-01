#!/usr/bin/env bash
set -euo pipefail

# Stage 2 runtime verification:
# Boots <baseline|uno> guest with GDB stub (-gdb tcp::1234), runs verify-plain
# with HOLD_FOR_GDB_SEC=15, attaches GDB while the eBPF kprobe is active,
# dumps live kernel text bytes around probe_addr, and programmatically verifies:
#   - baseline: int3 (0xcc) at probe_addr (NOT jump-opt 0xe9)
#   - uno:      5-byte NOP at probe_addr-5 patched to call kprobe_nop_tramp (0xe8 rel32),
#               and original instruction intact at probe_addr (NOT 0xcc, NOT 0xe9)

WORK_DIR="${WORK_DIR:-/work}"
MODE="${1:?Usage: $0 <baseline|uno>}"
SYMBOL="${2:-do_filp_open}"
SYSCALL_NAME="${3:-openat}"

EV_DIR="$WORK_DIR/results/evidence"
PROBE_JSON="$EV_DIR/probe_point_${MODE}.json"
VMLINUX="$WORK_DIR/build/$MODE/vmlinux"
CONSOLE_LOG="$EV_DIR/verify_plain_${MODE}.console.log"
GDB_OUT="$EV_DIR/gdb_runtime_${MODE}.txt"
VERIFY_JSON="$EV_DIR/runtime_probe_verify_${MODE}.json"

if [ ! -f "$PROBE_JSON" ]; then
    echo "ERROR: $PROBE_JSON not found; run scripts/verify_probe.sh first" >&2
    exit 1
fi

OFFSET_HEX=$(jq -r '.offset_hex' "$PROBE_JSON")
PROBE_ADDR=$(jq -r '.probe_addr' "$PROBE_JSON")
PROBE_BYTES=$(jq -r '.probe_bytes' "$PROBE_JSON")
GDB_PORT="${QEMU_GDB_PORT:-1234}"

TASK_SH="$WORK_DIR/build/task_verify_plain_${MODE}.sh"
cat > "$TASK_SH" <<EOF
#!/bin/bash
set -euo pipefail
export KERNEL_TAG="$MODE"
export SYMBOL="$SYMBOL"
export OFFSET="$OFFSET_HEX"
export SYSCALL_NAME="$SYSCALL_NAME"
export HOLD_FOR_GDB_SEC=15
export PLAIN_ITERS=5000
/work/scripts/run_experiment.sh verify-plain
EOF
chmod +x "$TASK_SH"

rm -f "$CONSOLE_LOG" "$GDB_OUT"

echo "=== [Stage 2] Booting $MODE guest with GDB stub on :$GDB_PORT (sym=$SYMBOL+$OFFSET_HEX addr=$PROBE_ADDR) ==="
ENABLE_GDB=1 QEMU_GDB_PORT="$GDB_PORT" \
    "$WORK_DIR/scripts/run_guest.sh" "$MODE" "$TASK_SH" >"$CONSOLE_LOG" 2>&1 &
QEMU_PID=$!

# Wait for PROBE_READY_FOR_GDB marker in serial console log
FOUND=0
for _ in $(seq 1 240); do
    if grep -q "PROBE_READY_FOR_GDB" "$CONSOLE_LOG" 2>/dev/null; then
        FOUND=1
        break
    fi
    if ! kill -0 "$QEMU_PID" 2>/dev/null; then
        echo "ERROR: QEMU exited before PROBE_READY_FOR_GDB" >&2
        tail -n 40 "$CONSOLE_LOG" >&2 || true
        exit 1
    fi
    sleep 0.5
done

if [ "$FOUND" -ne 1 ]; then
    echo "ERROR: Timed out waiting for PROBE_READY_FOR_GDB" >&2
    kill "$QEMU_PID" 2>/dev/null || true
    tail -n 40 "$CONSOLE_LOG" >&2 || true
    exit 1
fi

echo "=== [Stage 2] Attaching GDB to live $MODE guest at $PROBE_ADDR ==="
GDB_CMDS=(
    -q -batch "$VMLINUX"
    -ex "set pagination off"
    -ex "set confirm off"
    -ex "target remote 127.0.0.1:${GDB_PORT}"
    -ex "printf \"=== BYTES_AT_PROBE_MINUS_5 ===\\n\""
    -ex "x/16xb (${PROBE_ADDR} - 5)"
    -ex "printf \"=== DISASM_FROM_PROBE_MINUS_5 ===\\n\""
    -ex "x/4i (${PROBE_ADDR} - 5)"
    -ex "printf \"=== DISASM_AT_PROBE ===\\n\""
    -ex "x/2i ${PROBE_ADDR}"
)
if [ "$MODE" = "uno" ]; then
    GDB_CMDS+=(-ex "printf \"=== KPROBE_NOP_TRAMP_ADDR ===\\n\"" -ex "info address kprobe_nop_tramp")
fi
GDB_CMDS+=(-ex "detach" -ex "quit")

gdb "${GDB_CMDS[@]}" >"$GDB_OUT" 2>&1 || true
cat "$GDB_OUT"

echo "=== [Stage 2] Waiting for $MODE guest to finish verify-plain and poweroff ==="
wait "$QEMU_PID"

# Parse GDB output and verify runtime path
python3 - "$MODE" "$PROBE_JSON" "$GDB_OUT" "$EV_DIR/kprobes_list_${MODE}.txt" "$EV_DIR/plain_${MODE}_bench.json" "$EV_DIR/plain_${MODE}_bpf.json" "$VERIFY_JSON" <<'PY'
import json, re, struct, sys
from pathlib import Path

mode, probe_json, gdb_out, klist_path, bench_path, bpf_path, out_json = sys.argv[1:8]
probe = json.loads(Path(probe_json).read_text())
gdb_txt = Path(gdb_out).read_text()
klist = Path(klist_path).read_text().strip() if Path(klist_path).exists() else ""
bench = json.loads(Path(bench_path).read_text())
bpf = json.loads(Path(bpf_path).read_text())

# Parse 16 bytes starting at probe_addr - 5
m = re.search(r'=== BYTES_AT_PROBE_MINUS_5 ===\n(.*?)\n=== DISASM_FROM_PROBE_MINUS_5 ===', gdb_txt, re.S)
raw_bytes = []
if m:
    for line in m.group(1).splitlines():
        if ':' in line:
            rhs = line.split(':', 1)[1]
            raw_bytes.extend(int(tok, 16) for tok in re.findall(r'0x([0-9a-fA-F]{2})', rhs))

probe_addr = int(probe["probe_addr"], 16)
orig_bytes = [int(x, 16) for x in probe["probe_bytes"].split()]
prev5 = raw_bytes[0:5] if len(raw_bytes) >= 5 else []
at_probe = raw_bytes[5:10] if len(raw_bytes) >= 10 else []

tramp_addr = None
mt = re.search(r'kprobe_nop_tramp.*?(0x[0-9a-fA-F]+)', gdb_txt)
if mt:
    tramp_addr = int(mt.group(1), 16)

call_target = None
if len(prev5) == 5 and prev5[0] == 0xe8:
    rel32 = struct.unpack('<i', bytes(prev5[1:5]))[0]
    call_target = (probe_addr - 5) + 5 + rel32

ok_calls = bench["ok_calls"]
total_calls = bench["total_calls"]
bpf_hits = bpf["targets"][0]["bpf_hits"] if bpf.get("targets") else -1

if mode == "baseline":
    path_verified = (len(at_probe) >= 1 and at_probe[0] == 0xcc and "[OPTIMIZED]" not in klist)
    detected_path = "int3_trap" if (len(at_probe) >= 1 and at_probe[0] == 0xcc) else (
        "jump_opt" if (len(at_probe) >= 1 and at_probe[0] == 0xe9) else "unknown"
    )
else:
    path_verified = (
        len(prev5) == 5 and prev5[0] == 0xe8
        and tramp_addr is not None and call_target == tramp_addr
        and len(at_probe) >= len(orig_bytes) and at_probe[:len(orig_bytes)] == orig_bytes
    )
    detected_path = "uno_nop_to_call_trampoline" if path_verified else "unknown"

res = {
    "mode": mode,
    "symbol": probe["symbol"],
    "offset_hex": probe["offset_hex"],
    "probe_addr": probe["probe_addr"],
    "orig_probe_bytes": probe["probe_bytes"],
    "live_bytes_minus5": " ".join(f"{b:02x}" for b in prev5),
    "live_bytes_at_probe": " ".join(f"{b:02x}" for b in at_probe),
    "kprobe_nop_tramp_addr": f"0x{tramp_addr:x}" if tramp_addr is not None else None,
    "resolved_call_target": f"0x{call_target:x}" if call_target is not None else None,
    "kprobes_list": klist,
    "detected_path": detected_path,
    "path_verified": path_verified,
    "plain_total_calls": total_calls,
    "plain_ok_calls": ok_calls,
    "plain_bpf_hits": bpf_hits,
    "count_exact_match": (total_calls == ok_calls == bpf_hits),
}
Path(out_json).write_text(json.dumps(res, indent=2) + "\n")
print(json.dumps(res, indent=2))
if not res["path_verified"] or not res["count_exact_match"]:
    sys.exit(1)
PY
