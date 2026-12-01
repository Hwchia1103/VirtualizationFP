# 容器系統呼叫追蹤的成本分析：以 eBPF 比較 Kprobe 與 Uno-kprobe

**簡報名稱**　eBPF 容器追蹤：Kprobe 與 Uno-kprobe 的效能比較

**專題狀態**　**已完成實作、驗證與正式量測（2026-12-01）**。以下內容已依實測結果修訂，論文參考值、作者 microbenchmark（cycles）與本專題端到端容器實測（ns）皆分開標示。

## 1. 研究問題

在同一個容器 workload 上，透過 eBPF 追蹤同一個核心指令並依容器計數時，原版 Kprobe 與 Uno-kprobe 各會增加多少系統呼叫延遲？

- **功能驗證（已通過）**　eBPF 依 cgroup v2 ID 區分容器 A（10,000 次）與 B（50,000 次），兩核心之 userspace 呼叫數、成功數與 BPF hit 數皆 100% 一致（`fail_calls = 0`）。
- **主要量測（已完成）**　於 Baseline（A0/A1）與 Uno（B0/B1）各跑 10 輪交錯開關實驗（每輪 50,000 次 `openat()`），估算追蹤新增成本 `A1 − A0` 與 `B1 − B0` 及跨輪變異。
- **機制驗證（已通過）**　透過兩份 `vmlinux` 反組譯與 QEMU GDB stub 活體記憶體檢查，證實原版核心在 `do_filp_open+0x9a` 使用 `0xcc (int3)`，而 Uno 核心在 `do_filp_open+0xb0` 前將 5-byte NOP（`0f 1f 44 00 08`）即時改寫為 `e8 10 90 bb ff`（`call kprobe_nop_tramp`）。

本專題最終採用 `openat()`，研究範圍為容器開檔事件。經階段 2 與階段 3 驗證每個 `openat()` 恰好命中一次掛點且成功率為 100% 後，BPF hit 數與成功開檔次數精確對應。

## 2. 論文與專題的關係

Jia 等人的 USENIX ATC ’24 論文在 x86-64 Linux 上用 LLVM pass（`X86KprobeOpt`）於非 boostable 指令與基本塊邊界選擇性插入 5-byte `nop`（`0f 1f 44 00 08`）。在適用的掛點啟用探針時，核心把這個 `nop` 改寫成 `call`，跳到 `kprobe_nop_tramp` 執行 handler，再返回原本要執行的指令。[論文，第 3 節](https://www.usenix.org/system/files/atc24-jia.pdf)

| 實驗層級 | 測量內容與單位 | 數值紀錄 | 說明 |
|---|---|---|---|
| **論文 Table 4（文獻參考值）** | 實體機空 handler microbenchmark（cycles） | 6,235 vs. 612 cycles（10.2×） | 論文實體機基準，不與本機 VM 數據混用 |
| **本專題階段 1（作者 microbenchmark 重現）** | QEMU/KVM（`-smp 2 -m 2048 -cpu host`）執行 `kprobe_example.ko` + `../test`（cycles） | Baseline 中位數 **1,062 cycles**（`1062/1122/1027`） vs. Uno 中位數 **69 cycles**（`69/69/70`，**15.4×**） | 證實雙核心均可開機掛探針且 Uno 路徑顯著加速 |
| **本專題階段 4（端到端容器追蹤）** | Guest 內 Docker 容器重複 `openat()`，單點 eBPF cgroup v2 計數（ns，10 輪中位數） | Baseline `A1−A0`: p50 **+474.0 ns** / p95 **+908.5 ns**；Uno `B1−B0`: p50 **+343.0 ns** / p95 **+446.0 ns** | 端到端含 syscall、VFS 與 eBPF map 成本；兩核心追蹤增量差小於輪次間變異（IQR 473–2,030 ns） |
| **未掛探針靜態基準（對應論文第 4.2 節）** | `B0` vs. `A0` 未開啟追蹤之 `openat()` 延遲（ns） | `B0` 5,101.5 ns vs. `A0` 4,474.5 ns（+627 ns / +14.0%） | 反映選擇性 NOP 插入之靜態成本與編譯器版本差異（clang 16.0.5 vs. 18.1.3） |

## 3. 選定 Syscall 與掛點驗證結果

優先候選 **`openat()`** 首次驗證即通過所有條件（無需退回 `statx()` 或 `eventfd2()`）：
- **Workload**：重複對 tmpfs 內已存在檔案發出 `SYS_openat(AT_FDCWD, path, O_RDONLY, 0)`；以 `CLOCK_MONOTONIC` 僅計時 `openat()`，`close(fd)` 置於計時區間外。
- **選定邏輯指令**：`do_filp_open()`（`fs/namei.c`）內**第一次呼叫 `path_openat(&nd, op, flags | LOOKUP_RCU)`** 的 `callq` 指令（opcode `0xe8`）。即使發生 `-ECHILD` / `-ESTALE` 重試，該處仍只會執行一次；且 `0xe8` 在 x86 Kprobes `can_boost()` 中不可 boost，可確保 Baseline 核心即使開啟 `CONFIG_OPTPROBES=y` 也不會走一般 `0xe9` jump-opt。

| 核心 | 實際 `symbol + offset` | `vmlinux` 靜態反組譯 | 執行期活體 GDB 記憶體（掛上 eBPF 時） | `/sys/kernel/debug/kprobes/list` | 5,000 次普通行程命中 |
|---|---|---|---|---|---|
| **Baseline** | `do_filp_open+0x9a`（`0xffffffff8138276a`） | `e8 b1 00 00 00`（`callq path_openat`），無前置 5-byte NOP | `0xffffffff8138276a`: `cc b1 00 00 00`（**`int3`**） | `ffffffff8138276a  k  do_filp_open+0x9a` | `5000 / 5000` |
| **Uno** | `do_filp_open+0xb0`（`0xffffffff814cbd00`） | `-5`: `0f 1f 44 00 08`（`nopl 0x8(%rax,%rax)`）；`+0`: `e8 fb 00 00 00`（`callq path_openat`） | `0xffffffff814cbcfb`: `e8 10 90 bb ff`（**`call 0xffffffff81084d10 <kprobe_nop_tramp>`**）；`0xffffffff814cbd00`: `e8 fb 00 00 00` | `ffffffff814cbd00  k  do_filp_open+0xb0    [OPTIMIZED]` | `5000 / 5000` |

**為何不用 `[OPTIMIZED]` 單獨作為證據**：在 `CONFIG_OPTPROBES=y` 下，Linux 一般 jump-opt（`0xe9` 覆寫原指令）與 Uno NOP-opt（`0xe8` 改寫前置 NOP）在 `/sys/kernel/debug/kprobes/list` 中都會顯示 `[OPTIMIZED]`。本專題以 QEMU `-gdb tcp::1234` 搭配 `nokaslr` 直接讀取活體核心文字段，明確證實 Baseline 為 `0xcc (int3)`、Uno 為前置 `0xe8` 呼叫 `kprobe_nop_tramp` 且原指令未覆寫。

## 4. 系統架構與 Guest 容器方案

```mermaid
flowchart TB
    V["同一份 x86-64 QEMU/KVM guest（guest/rootfs.ext4 + snapshot=on），分別啟動 Baseline 與 Uno 核心"]
    V --> A["容器 A（virtualfp-bench:latest）"]
    V --> B["容器 B（virtualfp-bench:latest）"]
    V --> L["Guest 內容器外之 libbpf trace_loader"]
    A --> K["Guest kernel do_filp_open() 第一次 call path_openat"]
    B --> K
    L -->|"bpf_program__attach_kprobe_opts()"| K
    K --> P["syscall_trace.bpf.o 依 cgroup v2 ID 計數"]
    P --> M["BPF_MAP_TYPE_PERCPU_HASH"]
    M --> R["/work/results CSV、JSON 與比較圖"]
    A -->|"CLOCK_MONOTONIC ns 樣本"| R
    B -->|"CLOCK_MONOTONIC ns 樣本"| R
```

- **外層建置容器**：`uno-kprobe:latest`（由專案根目錄 [Dockerfile.uno-build](Dockerfile.uno-build) 建置，保持 `atc24-uno-kprobe/` 原始檔未修改），用於編譯雙核心與執行 QEMU/KVM。
- **共用 Guest Rootfs 與 Guest 內 Docker**：由 [Dockerfile.guest](Dockerfile.guest) 與 [scripts/build_guest_rootfs.sh](scripts/build_guest_rootfs.sh) 產出單一 `guest/rootfs.ext4`（Ubuntu 24.04 + `docker.io` + `containerd` + `runc` + `libbpf1`），兩顆核心以 `-drive file=guest/rootfs.ext4,if=virtio,snapshot=on` 啟動並透過 virtio-9p 掛載 `/work`。Guest 內 `dockerd` 以 `--storage-driver=overlay2 --exec-opt native.cgroupdriver=cgroupfs` 運作於 ext4 與統一 cgroup v2（`/sys/fs/cgroup/docker/<cid>`），並離線載入 `guest/virtualfp-bench.tar`（`virtualfp-bench:latest`）。
- **核心共同補齊設定**：兩份 `.config` 均在作者 `kernel.config` 基礎上共同啟用 `CONFIG_EXT4_FS=y`、`CONFIG_BRIDGE=y`、`CONFIG_BRIDGE_NETFILTER=y`、`CONFIG_VETH=y`、`CONFIG_IP_NF_NAT=y`、`CONFIG_CGROUP_BPF=y`、`CONFIG_PROC_KCORE=y`；兩核心僅在編譯器與 `CONFIG_KPROBES_NOP_OPT` 有差異。

| 實作元件 | 檔案路徑與實際職責 |
|---|---|
| Benchmark 程式 | [src/syscall_bench.c](src/syscall_bench.c)：靜態連結共用 entrypoint。支援 CPU pinning、暖機、預開輸出 CSV/JSON（避免計數期間觸發額外 `openat()`）、`access()` 起跑同步、`mkdir()` 完成同步與 `CLOCK_MONOTONIC` ns 取樣 |
| eBPF 程式 | [src/syscall_trace.bpf.c](src/syscall_trace.bpf.c)：單點 `SEC("kprobe")`，以 `bpf_get_current_cgroup_id()` 查預建 `BPF_MAP_TYPE_PERCPU_HASH` 計數 |
| Loader | [src/trace_loader.c](src/trace_loader.c)：由 `/proc/<pid>/cgroup` 解析 `0::<path>` 並以 `name_to_handle_at()` 取得 cgroup v2 ID，透過 `bpf_program__attach_kprobe_opts()` 附掛、等待 `kprobe_optimizer`（600 ms）、預建並清零各目標 key，停止後加總所有 CPU 計數 |
| 容器映像 | [Dockerfile.bench](Dockerfile.bench)：基於 `busybox:latest` 打包靜態 `syscall_bench`，A/B 共用 |
| 實驗腳本 | [scripts/run_experiment.sh](scripts/run_experiment.sh)（guest 內執行 `verify-plain` / `verify-containers` / `benchmark`）、[scripts/run_all_experiments.sh](scripts/run_all_experiments.sh)、[scripts/verify_probe.sh](scripts/verify_probe.sh)、[scripts/verify_probe_runtime.sh](scripts/verify_probe_runtime.sh) |
| 繪圖與統計 | [scripts/plot.py](scripts/plot.py)（搭配 [Dockerfile.plot](Dockerfile.plot) 產出 `results/container_counts.png`、`results/syscall_latency.png` 與 `results/latency_summary.json`） |

## 5. 實驗結果摘要

### 5.1 容器計數正確性（階段 3）

- **Baseline**（`do_filp_open+0x9a`）：容器 A（`cgid=79`）呼叫 `10,000` / 成功 `10,000` / 失敗 `0` / BPF hit **`10,000`**；容器 B（`cgid=138`）呼叫 `50,000` / 成功 `50,000` / 失敗 `0` / BPF hit **`50,000`**。
- **Uno**（`do_filp_open+0xb0`）：容器 A（`cgid=79`）`10,000 / 10,000 / 0` / BPF hit **`10,000`**；容器 B（`cgid=138`）`50,000 / 50,000 / 0` / BPF hit **`50,000`**（全域總命中 `60,149`，精確篩選出目標容器 `60,000` 次）。

### 5.2 Syscall 追蹤延遲（階段 4，A0/A1/B0/B1 各 10 輪交錯）

- 控制條件：每次單一 worker 容器、`--cpuset-cpus 1 --cpu 1`、每輪暖機 2,000 次 + 量測 50,000 次 `openat()`；所有 40 輪皆 `OK`（0 失敗、所有追蹤輪次 `bpf_hits=50,000`）。
- **各組跨輪中位數（IQR）**：
  - `A0`（Baseline OFF）：p50 **4,474.5 ns**（653.0）、p95 **7,408.5 ns**（1,374.8）
  - `A1`（Baseline ON）：p50 **4,948.5 ns**（400.8）、p95 **8,317.0 ns**（1,493.8）
  - `B0`（Uno OFF）：p50 **5,101.5 ns**（369.5）、p95 **8,549.0 ns**（663.0）
  - `B1`（Uno ON）：p50 **5,444.5 ns**（294.5）、p95 **8,995.0 ns**（1,079.8）
- **追蹤額外成本與變異**：
  - p50：`A1 − A0 = +474.0 ns`、`B1 − B0 = +343.0 ns`，Uno 減少 **131.0 ns**（小於合併 IQR `766.2 / 472.5 ns`）。
  - p95：`A1 − A0 = +908.5 ns`、`B1 − B0 = +446.0 ns`，Uno 減少 **462.5 ns**（小於合併 IQR `2,030.1 / 1,267.1 ns`）。
- **結論**：作者空 handler microbenchmark 下 Uno 展現明確 `15.4×`（`1,062 → 69 cycles`）加速；但在端到端容器 `openat()` + eBPF cgroup hash 計數場景下，單點探針節省的數百 ns 疊加於 ~4.5–5.1 μs 的 syscall 路徑與 eBPF map 成本之上，實測方向一致（Uno 增量較小）但差距小於筆電 WSL2/KVM 環境的輪次間變異。詳見 [results/environment_and_conclusion.md](results/environment_and_conclusion.md)。

## 6. 驗收狀態與現場 Demo

| 階段 | 狀態 | 關鍵證據 |
|---|---|---|
| 1. 重現作者 microbenchmark | **已完成** | `results/microbench_baseline.log`、`results/microbench_uno.log`、`results/microbench_summary.json` |
| 2. 確定 syscall 與 probe point | **已完成** | `results/evidence/disasm_{baseline,uno}_do_filp_open.txt`、`gdb_runtime_{baseline,uno}.txt`、`runtime_probe_verify_{baseline,uno}.json` |
| 3. 驗證容器計數 | **已完成** | `results/container_counts.json`、`results/container_counts.png` |
| 4. 產出正式量測與結論 | **已完成** | `results/latency_rounds.csv`、`results/latency_summary.json`、`results/raw/*.csv`、`results/syscall_latency.png`、`results/environment_and_conclusion.md` |

3–5 分鐘現場簡報與即時重跑流程詳見 [DEMO.md](DEMO.md)。
