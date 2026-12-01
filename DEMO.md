# 3–5 分鐘現場 Demo 流程

本流程對應 [spec.md](spec.md) 第 6 節。建議事先保留 `results/` 中的 10 輪正式量測結果與圖表，現場展示數據並即時重跑一次容器 A/B 計數驗證。

## 時間分配（共約 4 分鐘）

### 1. 研究問題與實驗控制（0:00 – 0:45）
- 說明比較目標：同一套 QEMU/KVM 硬體（`-smp 2 -m 2048 -cpu host`）、同一份 `guest/rootfs.ext4`（`snapshot=on`）與同一容器映像 `virtualfp-bench:latest` 上，比較原版 Kprobe（`int3`）與 Uno-kprobe（5-byte `nop → call kprobe_nop_tramp`）的單點 eBPF 容器追蹤成本。
- 說明先決驗證（階段 1）：於本機 QEMU/KVM 重現作者 microbenchmark（空 handler），Baseline 中位數 `1,062 cycles`、Uno 中位數 `69 cycles`（`15.4×` 加速；與論文 Table 4 實體機 `6,235 vs. 612 cycles` 分開標示）。

### 2. 現場重跑容器計數驗證（0:45 – 2:00）
- 展示 [results/container_counts.png](results/container_counts.png)（兩核心皆精確命中容器 A = `10,000`、容器 B = `50,000`、`fail = 0`）。
- 現場從 `[主機]` 一鍵重跑 Uno 核心的容器計數驗證（約 8 秒完成開機、啟動容器 A/B、掛載 eBPF 與對帳）：
  ```bash
  docker run --rm --device=/dev/kvm -v ~/VirtualFP:/work uno-kprobe:latest \
    /work/scripts/run_guest.sh uno /work/build/task_stage3_uno.sh
  ```
- 重點口述同步設計：預先開啟輸出檔、暖機完成後才由外層 loader 解析 `/proc/<pid>/cgroup` 取得 cgroup v2 ID、附掛 probe 並清零 per-CPU map；批次結束以 `mkdir()` 通知、先對 map 取快照再卸載 probe，徹底排除啟動與暖機汙染。

### 3. 四組效能實驗與圖表解讀（2:00 – 3:15）
- 展示 [results/syscall_latency.png](results/syscall_latency.png) 與 [results/latency_summary.json](results/latency_summary.json)：
  - **Baseline 追蹤成本（`A1 − A0`）**：p50 `+474.0 ns`（`4,474.5 → 4,948.5 ns`）、p95 `+908.5 ns`（`7,408.5 → 8,317.0 ns`）。
  - **Uno 追蹤成本（`B1 − B0`）**：p50 `+343.0 ns`（`5,101.5 → 5,444.5 ns`）、p95 `+446.0 ns`（`8,549.0 → 8,995.0 ns`）。
  - **誠實解讀**：Uno 的追蹤增量在方向上較低（p50 少 `131 ns`、p95 少 `462.5 ns`），但小於輪次間變異（IQR `473–2,030 ns`）；同時可觀察到未掛探針時 Uno 的靜態基準 `B0` 比 `A0` 高 `+627 ns`（+14.0%），呼應論文第 4.2 節選擇性 NOP 插入的靜態成本與編譯器版本差異。

### 4. 機制證據：反組譯與活體 GDB 記憶體對照（3:15 – 4:15）
- 展示 [results/evidence/gdb_runtime_baseline.txt](results/evidence/gdb_runtime_baseline.txt) 與 [results/evidence/gdb_runtime_uno.txt](results/evidence/gdb_runtime_uno.txt)：
  - **Baseline**（`do_filp_open+0x9a`）：`callq path_openat`（`0xe8`）無法被 `CONFIG_OPTPROBES` jump-optimize；活體記憶體 `0xffffffff8138276a` 確實為 `0xcc (int3)`。
  - **Uno**（`do_filp_open+0xb0`）：靜態編譯期於 `0xffffffff814cbcfb` 插入 5-byte NOP `0f 1f 44 00 08`；掛上同一支 eBPF 程式後，活體記憶體顯示該處被改寫為 `e8 10 90 bb ff`（`call 0xffffffff81084d10 <kprobe_nop_tramp>`），而 `0xffffffff814cbd00` 的 `call path_openat` 保持完整（明確區別於 `int3` 與一般 `0xe9` jump-opt）。
