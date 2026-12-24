#!/usr/bin/env bash
set -euo pipefail

# VirtualFP 5-Minute Video Demo Runner
# Runs each demo step cleanly in QEMU/KVM (writing ONLY to build/demo_out/,
# NEVER touching results/), suppresses noisy dmesg/docker logs by default,
# and renders aligned ANSI box-drawing tables for live presentation.
#
# Usage:
#   ./scripts/run_demo.sh <part1|part2|part2-opt|part3|part4|part5|all> [--verbose] [--replay] [--no-pause]

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
DEMO_OUT="$WORK_DIR/build/demo_out"
DOCKER_IMAGE="${DEMO_DOCKER_IMAGE:-uno-kprobe:latest}"

VERBOSE=0
REPLAY=0
NO_PAUSE=0
PART=""

for arg in "$@"; do
    case "$arg" in
        --verbose|-v) VERBOSE=1 ;;
        --replay|-r)  REPLAY=1 ;;
        --no-pause)   NO_PAUSE=1 ;;
        -h|--help)
            cat <<EOF
Usage: $0 <part> [options]

Parts:
  part1      編譯期反組譯 & 活體 GDB 機器碼鐵證 + 6 大模組總覽 (< 1s)
  part2      雙容器 cgroup v2 精準追蹤 (Uno核心, ~9s)
  part2-opt  [可選] Baseline vs Uno 同函式 5 狀態延遲斷崖 (~28s)
  part3      函式中段 VFS 內聯分流 + RingBuf 25x 喚醒調校 (~11s)
  part4      Mini-Tetragon 20 規則主動阻斷 + Intel 硬體 vPMU (~15s)
  part5      Uno-kprobe 4 大漏洞實機觸發與 eBPF 縱深緩解 (~30s)
  all        依序執行 part1 -> part2 -> part3 -> part4 -> part5

Options:
  --verbose, -v   顯示完整 QEMU/KVM 執行日誌（預設僅顯示進度並存檔至 build/demo_out/*.console.log）
  --replay,  -r   不重跑 QEMU，直接從上次 build/demo_out/ 結果重印表格（適合錄影前調整字體）
  --no-pause      執行 all 時各步驟間不暫停等待 Enter
EOF
            exit 0
            ;;
        part1|part2|part2-opt|part3|part4|part5|all)
            PART="$arg"
            ;;
        *)
            echo "ERROR: Unknown argument: $arg (use --help)" >&2
            exit 2
            ;;
    esac
done

if [ -z "$PART" ]; then
    echo "Usage: $0 <part1|part2|part2-opt|part3|part4|part5|all> [--verbose] [--replay] [--no-pause]" >&2
    exit 2
fi

mkdir -p "$DEMO_OUT"

C_CYAN=$'\033[1;36m'
C_DIM=$'\033[2m'
C_GREEN=$'\033[1;32m'
C_RED=$'\033[1;31m'
C_RESET=$'\033[0m'

run_guest_task() {
    local kernel_mode="$1"
    local task_script="$2"
    local log_name="$3"
    local desc="$4"
    local log_file="$DEMO_OUT/${log_name}.console.log"

    local t0 t1 elapsed
    t0=$(date +%s)

    if [ "$VERBOSE" -eq 1 ]; then
        printf "%s▶ %s%s\n" "$C_CYAN" "$desc" "$C_RESET"
        docker run --rm --device=/dev/kvm -v "$WORK_DIR:/work" "$DOCKER_IMAGE" \
            /work/scripts/run_guest.sh "$kernel_mode" "$task_script" \
            2>&1 | tee "$log_file"
        t1=$(date +%s)
        elapsed=$((t1 - t0))
        printf "%s✓ 完成 (%ss) | 完整日誌: build/demo_out/%s.console.log%s\n" \
            "$C_GREEN" "$elapsed" "$log_name" "$C_RESET"
        return 0
    fi

    printf "%s▶ %s%s" "$C_CYAN" "$desc" "$C_RESET"
    set +e
    docker run --rm --device=/dev/kvm -v "$WORK_DIR:/work" "$DOCKER_IMAGE" \
        /work/scripts/run_guest.sh "$kernel_mode" "$task_script" \
        >"$log_file" 2>&1 &
    local dpid=$!

    local spin='⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏'
    local idx=0
    while kill -0 "$dpid" 2>/dev/null; do
        t1=$(date +%s)
        elapsed=$((t1 - t0))
        printf "\r%s▶ %s %s %s(%ss)%s  " \
            "$C_CYAN" "$desc" "${spin:idx%10:1}" "$C_DIM" "$elapsed" "$C_RESET"
        idx=$((idx + 1))
        sleep 0.2
    done
    wait "$dpid"
    local rc=$?
    set -e

    t1=$(date +%s)
    elapsed=$((t1 - t0))
    if [ "$rc" -ne 0 ] || ! grep -q "Guest script exited with code 0" "$log_file"; then
        printf "\r%s✗ %s 失敗 (%ss)%s\n" "$C_RED" "$desc" "$elapsed" "$C_RESET"
        echo "  請檢查日誌: $log_file" >&2
        tail -n 30 "$log_file" >&2 || true
        return 1
    fi
    printf "\r%s✓ %s 完成 (%ss)%s %s[log: build/demo_out/%s.console.log]%s\n" \
        "$C_GREEN" "$desc" "$elapsed" "$C_RESET" "$C_DIM" "$log_name" "$C_RESET"
}

exec_part() {
    local p="$1"
    case "$p" in
        part1)
            python3 "$SCRIPT_DIR/demo_table.py" part1 --work-dir "$WORK_DIR"
            ;;
        part2)
            if [ "$REPLAY" -eq 0 ]; then
                run_guest_task uno /work/build/task_demo_part2.sh part2 \
                    "[Part 2] 啟動 Uno QEMU/KVM 執行雙容器 cgroup v2 追蹤 (A=10k, B=50k)"
            fi
            python3 "$SCRIPT_DIR/demo_table.py" part2 --work-dir "$WORK_DIR"
            ;;
        part2-opt)
            if [ "$REPLAY" -eq 0 ]; then
                run_guest_task baseline-clang16 /work/build/task_demo_part2_opt_baseline.sh part2_opt_baseline \
                    "[Part 2-opt 1/2] 啟動 Baseline-clang16 實測 __x64_sys_pread64 5 狀態"
                run_guest_task uno /work/build/task_demo_part2_opt_uno.sh part2_opt_uno \
                    "[Part 2-opt 2/2] 啟動 Uno-kprobe 實測 __x64_sys_pread64 5 狀態"
            fi
            python3 "$SCRIPT_DIR/demo_table.py" part2-opt --work-dir "$WORK_DIR"
            ;;
        part3)
            if [ "$REPLAY" -eq 0 ]; then
                run_guest_task uno /work/build/task_demo_part3.sh part3 \
                    "[Part 3] 啟動 Uno QEMU/KVM 執行 VFS 中段分流與 RingBuf 25x 調校"
            fi
            python3 "$SCRIPT_DIR/demo_table.py" part3 --work-dir "$WORK_DIR"
            ;;
        part4)
            if [ "$REPLAY" -eq 0 ]; then
                run_guest_task uno /work/build/task_demo_part4.sh part4 \
                    "[Part 4] 啟動 Uno QEMU/KVM 執行 20 規則主動阻斷 + Intel 硬體 vPMU"
            fi
            python3 "$SCRIPT_DIR/demo_table.py" part4 --work-dir "$WORK_DIR"
            ;;
        part5)
            if [ "$REPLAY" -eq 0 ]; then
                run_guest_task uno /work/build/task_demo_part5.sh part5 \
                    "[Part 5] 啟動 Uno QEMU/KVM 實機觸發 4 漏洞並驗證 eBPF 縱深緩解"
            fi
            python3 "$SCRIPT_DIR/demo_table.py" part5 --work-dir "$WORK_DIR"
            ;;
    esac
}

if [ "$PART" = "all" ]; then
    for p in part1 part2 part3 part4 part5; do
        exec_part "$p"
        if [ "$NO_PAUSE" -eq 0 ] && [ "$p" != "part5" ]; then
            printf "%s── 按 Enter 繼續下一個 Demo 步驟 (%s 後續) ──%s" "$C_DIM" "$p" "$C_RESET"
            read -r _
        fi
    done
else
    exec_part "$PART"
fi
