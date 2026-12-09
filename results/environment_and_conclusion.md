# 實驗環境、掛點證據與量測結論

## 1. 主機、VM 與雙核心設定

| 項目 | 設定值 |
|---|---|
| 主機環境 | Acer Nitro5 WSL2（Linux `6.18.58.1-microsoft-standard-WSL2 x86_64`），4 vCPU、15 GiB RAM（`.wslconfig` `memory=16GB`）、4.0 GiB Swap |
| 加速器與 QEMU 設定 | **KVM 硬體加速**（`-machine accel=kvm -cpu host -smp 2 -m 2048`），TSC 頻率約 `2303.998 MHz` |
| 共用 Guest Rootfs | `guest/rootfs.ext4`（Ubuntu 24.04 + `docker.io 29.1.3` + `containerd 2.2.1` + `runc 1.3.4` + `libbpf1 1.3.0`），每次啟動皆以 QEMU `snapshot=on` 還原乾淨狀態 |
| Guest 容器架構 | Guest 內執行 `dockerd --storage-driver=overlay2 --exec-opt native.cgroupdriver=cgroupfs`（ext4 上執行 overlay2、統一 cgroup v2 `/sys/fs/cgroup/docker/<cid>`），容器 A/B 使用同一離線映像 `virtualfp-bench:latest`（`busybox:latest` + static `syscall_bench`） |
| 作者 repo commit | `atc24-uno-kprobe` @ `c026cf9aeae217e28d857aebd4a5d15110d83608`（原始 repo 未修改；低記憶體建置使用專案根目錄 `Dockerfile.uno-build`） |
| **Baseline 核心（clang-18）** | Linux `6.3.6`，編譯於 `build/baseline/`，`Ubuntu clang version 18.1.3 (1ubuntu1)`、`Ubuntu LLD 18.1.3`；`# CONFIG_KPROBES_NOP_OPT is not set`、`CONFIG_OPTPROBES=y`、`CONFIG_CFI_CLANG=y` |
| **Baseline-clang16 控制核心** | Linux `6.3.6`，編譯於 `build/baseline-clang16/`，未修改官方 `Ubuntu clang version 16.0.6 (23ubuntu4)`、`Ubuntu LLD 16.0.6`；`# CONFIG_KPROBES_NOP_OPT is not set`、`CONFIG_OPTPROBES=y`、`CONFIG_CFI_CLANG=y`（排除 clang 16 vs 18 編譯器版本干擾，且不觸發修改版 LLVM 的 `X86KprobeOpt` pass） |
| **Uno 核心（clang-16）** | Linux `6.3.6`，編譯於 `build/uno/`，作者修改版 `/atc24/llvm-project/build/bin/clang`（`clang version 16.0.5`、`LLD 16.0.5`，含 `X86KprobeOpt` pass）；`CONFIG_KPROBES_NOP_OPT=y`、`CONFIG_OPTPROBES=y`、`CONFIG_CFI_CLANG=y` |

兩顆核心在既有 `kernel.config` 基礎上共同啟用同一組 eBPF 與 Docker-in-QEMU 必要選項：`CONFIG_BPF=y`、`CONFIG_BPF_SYSCALL=y`、`CONFIG_BPF_JIT=y`、`CONFIG_BPF_EVENTS=y`、`CONFIG_DEBUG_INFO_BTF=y`、`CONFIG_KPROBES=y`、`CONFIG_OPTPROBES=y`、`CONFIG_KPROBE_EVENTS=y`、`CONFIG_OVERLAY_FS=y`、`CONFIG_EXT4_FS=y`、`CONFIG_BRIDGE=y`、`CONFIG_BRIDGE_NETFILTER=y`、`CONFIG_VETH=y`、`CONFIG_IP_NF_NAT=y`、`CONFIG_PROC_KCORE=y`。

---

## 2. 階段 1：作者 Microbenchmark 重現（cycles）

| 來源 / 實驗條件 | Baseline（`int3`） | Uno（NOP-opt） | 比值 | 證據檔案 |
|---|---:|---:|---:|---|
| 論文 Table 4（實體機參考值，非本機實測） | 6,235 cycles | 612 cycles | 10.2× | `atc24-uno-kprobe/atc24-paper.pdf` |
| **本機 QEMU/KVM 重現**（`kprobe_example.ko` + `../test`，3 次執行） | `1,062 / 1,122 / 1,027`（中位數 **1,062 cycles**） | `69 / 69 / 70`（中位數 **69 cycles**） | **15.4×** | `results/microbench_baseline.log`、`results/microbench_uno.log`、`results/microbench_summary.json` |

- Baseline 掛點：`kprobe_bench_test_func+0x33`（`0xffffffff8106b643: 41 d0 e8 shrb %r8b`），`/sys/kernel/debug/kprobes/list` 無 `[OPTIMIZED]`。
- Uno 掛點：`kprobe_bench_test_func+0x3d`（`0xffffffff8108f348: 0f 1f 44 00 08 nopl 0x8(%rax,%rax)` 緊接 `0xffffffff8108f34d: 41 d0 e8 shrb %r8b`），`/sys/kernel/debug/kprobes/list` 顯示 `[OPTIMIZED]`。

---

## 3. 階段 2：Syscall 掛點反組譯與執行期路徑證據

選定 syscall：**`openat()`**；掛點：**`do_filp_open()` 內第一次呼叫 `path_openat()` 的 `callq` 指令（`0xe8`）**。
原因：`0xe8`（near call）在 Linux `can_boost()` 中不可 boost，因此 Baseline 核心即使開啟 `CONFIG_OPTPROBES=y` 也無法走一般 `0xe9` jump-opt，只能維持 `int3`；而 Uno 的 `X86KprobeOpt` pass 在其正前方插入 5-byte NOP `0f 1f 44 00 08`，使 Uno 核心於執行期將該 NOP 改寫為 `call kprobe_nop_tramp`。

| 驗證項目 | Baseline 核心 | Uno 核心 |
|---|---|---|
| 目標符號與偏移 | `do_filp_open+0x9a`（`0xffffffff8138276a`） | `do_filp_open+0xb0`（`0xffffffff814cbd00`） |
| 靜態 `vmlinux` 指令 | `e8 b1 00 00 00`（`callq path_openat`），前條 `48 89 de`（無 5-byte NOP） | 前條 `0xffffffff814cbcfb: 0f 1f 44 00 08`（`nopl 0x8(%rax,%rax)`）；掛點 `e8 fb 00 00 00`（`callq path_openat`） |
| 執行期 GDB 活體記憶體（掛上同一支 eBPF 程式時） | `0xffffffff8138276a`: **`cc`** b1 00 00 00（**`int3`**） | `0xffffffff814cbcfb`: **`e8 10 90 bb ff`**（**`call 0xffffffff81084d10 <kprobe_nop_tramp>`**）；`0xffffffff814cbd00`: `e8 fb 00 00 00`（原 `call path_openat` 完整無損） |
| `/sys/kernel/debug/kprobes/list` | `ffffffff8138276a  k  do_filp_open+0x9a` | `ffffffff814cbd00  k  do_filp_open+0xb0    [OPTIMIZED]` |
| 普通行程驗證（5,000 次 `openat()`） | `total=5000`, `ok=5000`, `bpf_hits=5000` | `total=5000`, `ok=5000`, `bpf_hits=5000` |
| 證據檔案 | `results/evidence/disasm_baseline_do_filp_open.txt`、`gdb_runtime_baseline.txt`、`runtime_probe_verify_baseline.json` | `results/evidence/disasm_uno_do_filp_open.txt`、`gdb_runtime_uno.txt`、`runtime_probe_verify_uno.json` |

---

## 4. 階段 3：容器 A / B 計數正確性驗證

在兩顆核心之 QEMU guest 內以 Docker 同時啟動容器 A（10,000 次）與 B（50,000 次），完成暖機與預開輸出檔後再附掛 eBPF kprobe 並預建 cgroup v2 ID key，批次完成即以 `mkdir` 同步並先快照卸載 probe，完全排除啟動、暖機與結束汙染。

| 核心 | 容器 | cgroup v2 ID | Userspace 呼叫數 | Userspace 成功數 | 失敗數 | eBPF Hit 數 | 結果 |
|---|---|---:|---:|---:|---:|---:|---|
| Baseline | A | `79` | 10,000 | 10,000 | 0 | **10,000** | 完全一致 |
| Baseline | B | `138` | 50,000 | 50,000 | 0 | **50,000** | 完全一致 |
| Uno | A | `79` | 10,000 | 10,000 | 0 | **10,000** | 完全一致 |
| Uno | B | `138` | 50,000 | 50,000 | 0 | **50,000** | 完全一致 |

原始資料：`results/container_counts.json`；圖表：`results/container_counts.png`。

---

## 5. 階段 4：正式端到端容器 Syscall 延遲量測（ns）

控制條件：單一 worker 容器、固定 `--cpuset-cpus 1` 與 `--cpu 1`、每輪暖機 2,000 次、正式量測 50,000 次 `openat()`（tmpfs 檔案，`close()` 在計時區間外）、每顆核心交錯執行 10 輪 OFF/ON（共 40 輪，全部 `status=OK`、`fail_calls=0`、開啟追蹤輪次 `bpf_hits=50000`）。

### 各組跨輪統計摘要（10 輪中位數、IQR 與範圍，單位：ns）

| 組別 | 核心與狀態 | p50 中位數（IQR） | p50 範圍 `[min, max]` | p95 中位數（IQR） | p95 範圍 `[min, max]` |
|---|---|---:|---:|---:|---:|
| **A0** | Baseline，追蹤關閉 | **4,474.5**（653.0） | `[4,239, 5,064]` | **7,408.5**（1,374.8） | `[6,686, 9,736]` |
| **A1** | Baseline，追蹤開啟 | **4,948.5**（400.8） | `[4,557, 5,344]` | **8,317.0**（1,493.8） | `[7,225, 9,673]` |
| **B0** | Uno，追蹤關閉 | **5,101.5**（369.5） | `[4,680, 5,439]` | **8,549.0**（663.0） | `[7,944, 9,368]` |
| **B1** | Uno，追蹤開啟 | **5,444.5**（294.5） | `[5,187, 6,015]` | **8,995.0**（1,079.8） | `[8,188, 10,279]` |

### 追蹤額外成本與變異分析（單位：ns）

| 指標 | Baseline 額外成本（`A1 − A0`） | Uno 額外成本（`B1 − B0`） | 兩者差值（`(A1−A0) − (B1−B0)`） | 跨輪合併 IQR（Baseline / Uno） | 判讀 |
|---|---:|---:|---:|---:|---|
| **p50** | **+474.0 ns** | **+343.0 ns** | **+131.0 ns**（Uno 少約 27.6%） | 766.2 ns / 472.5 ns | 方向上 Uno 追蹤增量較低，但 **131 ns 差值小於輪次間變異** |
| **p95** | **+908.5 ns** | **+446.0 ns** | **+462.5 ns**（Uno 少約 50.9%） | 2,030.1 ns / 1,267.1 ns | 方向上 Uno 尾端增量較低，但 **462.5 ns 差值小於輪次間變異** |
| **同輪配對中位數**（paired `r=1..10`） | p50: **+398.0 ns**（sd 462.5）；p95: **+732.0 ns**（sd 1,406.1） | p50: **+359.5 ns**（sd 432.9）；p95: **+505.0 ns**（sd 983.6） | p50: +38.5 ns；p95: +227.0 ns | — | 配對後同樣顯示 Uno 略低但未顯著超過單輪雜訊 |

### 關鍵結論與詮釋

1. **機制與微基準明確驗證**：在作者 microbenchmark（空 handler）下，QEMU/KVM 實測 Baseline（`int3`）為 `1,062 cycles`（約 461 ns @ 2.304 GHz）、Uno（`nop → call`）為 `69 cycles`（約 30 ns），確認 Uno 在純探針觸發機制上確實節省約 **~430 ns / 15.4×**；且活體 GDB 記憶體證實 `do_filp_open()` 掛點在兩核心確實走不同路徑（`int3` vs. `call kprobe_nop_tramp`）。
2. **端到端容器 eBPF 追蹤增量縮窄且受輪次變異主導**：在實際容器 `openat()` 端到端量測中，單次 syscall 本身耗時約 `4,500–5,100 ns`（含 syscall 進出、VFS/tmpfs 查找、以及 eBPF handler 內固定成本 `bpf_get_current_cgroup_id()` + `PERCPU_HASH` lookup）。雖然中位數增量呈現 Baseline `A1 − A0 = +474 ns`（p95 `+908.5 ns`）高於 Uno `B1 − B0 = +343 ns`（p95 `+446.0 ns`），但兩者的差距（p50 `131 ns`、p95 `462.5 ns`）**小於 WSL2 + QEMU/KVM 筆電環境下的輪次間變異（IQR 473–2,030 ns）**，因此不能宣稱端到端單點追蹤下有統計顯著差距，應照實報告。
3. **未掛探針時的靜態基準成本（`B0 − A0`）**：實測未開啟追蹤時，Uno 核心（`B0` p50 `5,101.5 ns`）較 Baseline（`A0` p50 `4,474.5 ns`）多出約 `+627 ns`（`+14.0%`）。這同時反映了論文第 4.2 節指出的選擇性 5-byte NOP 插入對未掛探針路徑的靜態成本（論文 LEBench 報告平均約 +10%），以及兩核心所用編譯器版本差異（Uno 使用修改版 `clang 16.0.5`，Baseline 使用 Ubuntu 24.04 預設 `clang 18.1.3`）。

原始資料：`results/latency_rounds.csv`、`results/latency_summary.json`、`results/raw/*.csv`；圖表：`results/syscall_latency.png`、`results/latency_distribution_and_rounds.png`（200 萬筆原始樣本 eCDF 與逐輪配對檢定，Mann-Whitney U `p = 0.94`）。

---

## 6. 延伸實驗與深度控制變因分析（2026-12-08）

為回應單點實驗留下的關鍵系統問題（編譯器版本干擾、全核心覆蓋率、多探針擴展性、多容器併發吞吐量與跨 syscall 靜態成本），額外補建未修改官方 `clang-16.0.6` 控制核心並執行 5 項自動化延伸實驗（總計新增 116 輪容器實驗，全數 `status=OK`、`fail_calls=0`、`bpf_hits` 100% 精準）。

### 6.1 同編譯器版本控制組（`baseline-clang16`）與三方體積／靜態成本拆解

| 指標 | Baseline (`clang-18`) | Baseline-clang16 (`clang-16`, 無 NOP) | Uno (`clang-16`, 5B NOP) | 判讀 |
|---|---:|---:|---:|---|
| `do_filp_open()` 大小 | 308 B | 318 B (`+3.2%`) | **415 B** (`+34.7%`) | 膨脹幾乎全由 5-byte NOP 造成 |
| `path_openat()` 大小 | 3,301 B | 3,393 B (`+2.8%`) | **4,950 B** (`+50.0%`) | 熱路徑函式膨脹達 +50% |
| `do_sys_openat2()` 大小 | 330 B | 330 B (`+0.0%`) | **488 B** (`+47.9%`) | 兩版 Baseline 完全相同 |
| `vmlinux` text (`size`) | 26.64 MB | 26.66 MB (`+0.1%`) | **31.06 MB** (`+16.6%`) | 全核心增加 `+4.42 MB` |
| 壓縮 `bzImage` 大小 | 11.57 MB | 11.56 MB (`-0.1%`) | **12.21 MB** (`+5.5%`) | 壓縮映像同步膨脹 |
| 未掛探針 `openat()` p50（10 輪中位數 / IQR） | `4,474.5 ns` (653.0) | **`4,326.5 ns`** (261.8) | **`5,101.5 ns`** (369.5) | `clang-16` 反而比 `clang-18` 快 `-148 ns`；**Uno 純 NOP 靜態成本達 `+775 ns`（`+17.9%`）** |
| 單掛點 `openat()` p50（10 輪中位數 / IQR） | `4,948.5 ns` (400.8) | `4,501.5 ns` (205.0) | `5,444.5 ns` (294.5) | `C1 − C0 = +175.0 ns`（p95: `7,463.5 → 7,442.5 ns`） |

原始資料：`results/clang16_rounds.csv`、`results/kernel_size_summary.json`；圖表：`results/static_cost_tradeoff.png`。

### 6.2 全核心 Trapless 覆蓋率掃描（論文 Table 1 & Table 3 實測重現）

以 `scripts/analyze_kprobe_coverage.py` 靜態掃描三顆 `vmlinux` 的 `.text` 區段與 VFS `openat()` 相關函式群（`do_sys_openat2`、`do_filp_open`、`path_openat`、`getname_flags`、`getname`、`alloc_fd`、`fd_install`）：

| 核心 | 解碼 `.text` 總指令數 | 插入 `0f 1f 44 00 08` 數 | 不可 Boost 指令數（佔比） | 不可 Boost 救回比例 | 全核心 `callq` 救回比例 | VFS `callq` 救回比例 | 全核心 Trapless 覆蓋率 |
|---|---:|---:|---:|---:|---:|---:|---:|
| **Baseline (`clang-18`)** | 3,921,275 | 0 | 827,378 (21.10%) | 0.0% | 0.0% | 0.0% | **78.90%** |
| **Baseline-clang16** | 3,923,088 | 0 | 830,580 (21.17%) | 0.0% | 0.0% | 0.0% | **78.83%** |
| **Uno (`clang-16`)** | 3,879,957 | **838,082** | 830,632 (21.41%) | **90.78%** (754,043) | **99.44%** (201,243 / 202,373) | **100.0%** (122 / 122) | **98.03%** |

- 另計 Uno 同時對 80,819 條基本塊尾端指令補插了 5-byte NOP。此掃描結果與論文 Table 1 & Table 3（`79% → 96%`）高度吻合。
- 原始資料：`results/kprobe_coverage_summary.json`；圖表：`results/kprobe_coverage.png`、`results/compile_to_runtime_mechanism.png`。

### 6.3 多探針 eBPF 擴展實驗（`N = 0, 1, 3, 5` 個不可 Boost `callq` 掛點）

沿單次 `openat()` 必經路徑選定 5 個不可 boost 的 `callq`（`0xe8`）掛點（`do_filp_open → path_openat` 與 `do_sys_openat2 → build_open_flags / getname / get_unused_fd_flags / do_filp_open`），每顆核心跑 5 輪交錯（共 60 輪，每輪 50,000 次 `openat()`，固定 CPU 1）。所有 60 輪皆 `status=OK`、`bpf_hits = N × 50,000` 100% 精準；Baseline 與 `baseline-clang16` 均 `opt=0/N`，Uno 均 `opt=N/N`。

| 核心 | `N=0` p50 (ns) | `N=1` p50 / 增量 | `N=3` p50 / 增量 | `N=5` p50 / 增量 | 邊際斜率（ns / probe） |
|---|---:|---:|---:|---:|---:|
| **Baseline (`clang-18`, `int3`)** | 4,150 | 4,683 (`+533`) | 5,193 (`+1,043`) | 5,763 (`+1,613`) | `+308.6 ns/probe` |
| **Baseline-clang16 (`int3`)** | 4,235 | 4,599 (`+364`) | 5,311 (`+1,076`) | 5,693 (`+1,458`) | `+295.7 ns/probe` |
| **Uno (`NOP-opt`)** | 4,955 | 5,314 (`+359`) | 5,771 (`+816`) | 6,759 (`+1,804`) | `+347.4 ns/probe` |

- `N = 5` 配對增量 Mann-Whitney U 檢定（`baseline-clang16` vs. `uno`）：`p = 0.3472`（邊際斜率未達顯著差異）。
- **底層機制解析**：不同於微基準的 `shrb %r8b`（不可模擬，Baseline 須承受**雙次** `int3` 陷阱），`callq` 指令在 x86 Linux kprobes 中由 `int3_emulate_call()` 直接模擬而**僅觸發單次陷阱**；同時在真實 eBPF 追蹤下，每個掛點皆須承擔 `kprobe_nop_callback()` 的 `get_kprobe()` hash 查找 + `bpf_prog_run` + `bpf_get_current_cgroup_id()` + `PERCPU_HASH` 查找等固定成本，故每點邊際耗時均落在 ~300–350 ns，而 Uno 無法在 5 掛點內靠邊際差距抵銷其 `+775 ns` 靜態 NOP 稅。
- 原始資料：`results/multiprobe_rounds.csv`、`results/multiprobe_summary.json`；圖表：`results/multiprobe_scaling.png`。

### 6.4 多容器併發吞吐量（2 與 4 容器同時執行 `openat()`）

在不鎖定單一 vCPU 的情況下，同時啟動 2 個（總 100k 次 `openat()`）與 4 個（總 200k 次 `openat()`）容器，各執行 3 輪交錯 OFF / ON（共 36 輪，全部 `status=OK`，每個容器獨立 cgroup v2 `bpf_hits` 皆 100% 精準等於各自 `ok_calls = 50,000`）：

| 核心 | 2 容器 OFF (ops/s) | 2 容器 ON (ops/s / 變化) | 4 容器 OFF (ops/s) | 4 容器 ON (ops/s / 變化) |
|---|---:|---:|---:|---:|
| **Baseline (`clang-18`)** | 238,482 | 215,704 (`-9.6%`) | 210,126 | 189,842 (`-9.7%`) |
| **Baseline-clang16** | 195,730 | 209,837 (`+7.2%`) | 238,972 | 186,124 (`-22.1%`) |
| **Uno (`clang-16`)** | 166,197 | 172,566 (`+3.8%`) | 181,866 | 176,844 (`-2.8%`) |

- 在 4 容器高併發下，開啟 eBPF 追蹤使 Baseline 吞吐量下降 `-9.7%` 至 `-22.1%`，而 Uno 僅下降 **`-2.8%`**（動態衝擊較小），但受制於未掛探針時靜態基準較低，總吞吐量絕對值仍略低於 Baseline。
- 原始資料：`results/throughput_rounds.csv`；圖表：`results/multicontainer_throughput.png`。

### 6.5 Mini-LEBench：跨 7 種 Syscall 未掛探針靜態開銷

固定 CPU 1、每組 5 輪 × 20,000 次（未掛探針），比較 3 顆核心之 p50 中位數（ns）：

| Syscall | Baseline (`clang-18`) | Baseline-clang16 (無 NOP) | Uno (5B NOP) | Uno vs. `clang-16` 靜態開銷 |
|---|---:|---:|---:|---:|
| `getpid` | 201.0 | 202.0 | 223.0 | **+10.4%** |
| `eventfd2` | 5,654.0 | 5,427.0 | 6,186.0 | **+14.0%** |
| `read` | 441.0 | 410.0 | 499.0 | **+21.7%** |
| `write` | 752.0 | 676.0 | 799.0 | **+18.2%** |
| `statx` | 2,253.0 | 2,227.0 | 2,583.0 | **+16.0%** |
| `openat` | 4,052.0 | 4,072.0 | 5,021.0 | **+23.3%** |
| `mmap_munmap` | 30,546.0 | 30,456.0 | 37,564.0 | **+23.3%** |
| **7 項平均** | — | — | — | **+18.1%**（論文實體機 LEBench 參考值約 `+10%`） |

- 原始資料：`results/mini_lebench_static.csv`；圖表：`results/mini_lebench_static.png`。

---

## 7. 評測盲點補齊：極短 Syscall 雙次陷阱、完整 Hook 光譜與 Handler 開銷歸因（2026-12-09）

為徹底拆解 Kprobe 與 Uno-kprobe 在真實 eBPF 容器場景下的差距，新增 [ebpf_spectrum.bpf.c](file:///home/chia/VirtualFP/src/ebpf_spectrum.bpf.c)、[spectrum_loader.c](file:///home/chia/VirtualFP/src/spectrum_loader.c)、[find_nonemul_sites.py](file:///home/chia/VirtualFP/scripts/find_nonemul_sites.py) 與 [run_blindspot_guest.sh](file:///home/chia/VirtualFP/scripts/run_blindspot_guest.sh)，於同編譯器控制組（`baseline-clang16` vs. `uno`）執行 **430 輪**容器量測（每輪 50,000 次、固定 CPU 1、`spectrum_loader` 固定 CPU 0 避免 RingBuf consumer 搶佔 CPU 1）。全部 430 輪皆 `status=OK`、`fail_calls=0`、`bpf_hits` 100% 精準，且累計 2,000,000 筆 RingBuf 事件 `drop=0`。

### 7.1 極短 Syscall 與不可模擬（雙次陷阱 `#BP + #DB`）多探針擴展與反超交叉點

不同於第 6.3 節選用的 `callq`（`0xe8`，Linux `int3_emulate_call()` 僅需**單次** trap），本節依 `arch/x86/kernel/kprobes/core.c` 挑選出**既不可 boost 又不可模擬**（Grp2/Grp3 指令 `0xc1`/`0xf6`/`0xf7`，Baseline 必須承受 `#BP` + 硬體 single-step `#DB` **雙次陷阱**，Uno 全數 `opt=N/N [OPTIMIZED]`）之 1× 必經掛點：
- `getpid()`：`__task_pid_nr_ns` 內 2 條 `shl $0x4`（`0xc1`）
- `read / pread64()`：`__x64_sys_pread64`（2 條 `testb`/`test` `0xf6`）、`vfs_read`（`testb` `0xf6`）、`shmem_file_read_iter`（2 條 `sar $0xc` `0xc1`）
- `openat()`：`do_sys_openat2`（`testb` `0xf6`）、`build_open_flags`（`test` `0xf7`、`shr` `0xc1`）、`alloc_fd`（`shr` `0xc1`、`testl` `0xf7`）

| Syscall（未掛探針靜態基準） | 核心 | `N=0` p50 | `N=1` p50 | `N=2` / `N=3` p50 | `N=5` p50 | 每掛點斜率（ns/probe） | 絕對延遲反超交叉點 `N*` |
|---|---|---:|---:|---:|---:|---:|---:|
| **`getpid()`** | `baseline-clang16`（雙次 trap） | 182 ns | 633 ns | `N=2`: 1,074 ns | — | **+446 ns/probe** | **`N* ≈ 0.15`**（`N=1` 即反超 **-28.1%**，`N=2` **-35.6%**） |
| **`getpid()`** | `uno`（NOP-opt） | 213 ns | **455 ns** | `N=2`: **692 ns** | — | **+239 ns/probe**（1.86×） | |
| **`read / pread64()`** | `baseline-clang16`（雙次 trap） | 371 ns | 845 ns | `N=3`: 1,737 ns | 2,618 ns | **+448 ns/probe** | **`N* ≈ 0.28`**（`N=1` 即反超 **-20.9%**，`N=5` **-37.8%**） |
| **`read / pread64()`** | `uno`（NOP-opt） | 429 ns | **668 ns** | `N=3`: **1,130 ns** | **1,629 ns** | **+239 ns/probe**（1.87×） | |
| **`openat()`** | `baseline-clang16`（雙次 trap） | 3,803 ns | 4,383 ns | `N=3`: 5,273 ns | 6,314 ns | **+494 ns/probe** | **`N* ≈ 4.33`**（`N=5` 反超 Baseline **-196 ns**！） |
| **`openat()`** | `uno`（NOP-opt） | 4,617 ns | 4,810 ns | `N=3`: 5,451 ns | **6,118 ns** | **+306 ns/probe**（1.61×） | |

- **核心發現**：指令是否可模擬是決定 Uno 端到端收益的分水嶺。在不可模擬雙次陷阱指令上，Uno 每掛點邊際開銷穩定較 Baseline 低 **~200 ns/probe**（`1.61–1.87×`）；短 syscall 在單一掛點（`N=1`）即可直接彌補靜態 NOP 稅並反超絕對延遲，即便高靜態稅的 `openat()`（`+814 ns`）亦於 `N=5` 正式交叉反超。
- 原始資料：`results/nonemul_scaling_rounds.csv`、`results/blindspot_summary.json`、`results/evidence/nonemul_sites_*.json`；圖表：`results/nonemul_short_syscall_scaling.png`。

### 7.2 同任務、不同 eBPF Hook 完整效能光譜（Δp50 over Unprobed OFF）

使用完全相同的容器 cgroup v2 `PERCPU_HASH` 計數邏輯，並排量測函式入口／靜態 Hook 與函式中段 Kprobe（5 輪中位數，單位：ns）：

| Hook 類型 | 掛載位置／底層機制 | `read` Baseline Δp50 | `read` Uno Δp50 | `openat` Baseline Δp50 | `openat` Uno Δp50 |
|---|---|---:|---:|---:|---:|
| `raw_tp/sys_enter` | 靜態 raw tracepoint（過濾 `__NR_openat`） | — | — | +83 | +292 |
| `tp/syscalls/sys_enter_openat` | 靜態 tracepoint | — | — | +294 | +437 |
| `fentry` | 函式入口（BTF BPF trampoline） | **+177** | +215 | +295 | +585 |
| `kprobe+0x0` | 函式入口（`CONFIG_KPROBES_ON_FTRACE` `[FTRACE]`） | **+198** | +247 | +350 | +438 |
| `kprobe.multi` | 函式入口（`CONFIG_FPROBE`） | **+165** | +240 | +320 | +482 |
| `kprobe` 中段 `callq` | 函式中段（Baseline 單次 trap vs. Uno NOP-opt） | **+312** | **+236** | +285 | +328 |
| `kprobe` 中段 `non-emul` | 函式中段（Baseline 雙次 trap vs. Uno NOP-opt） | **+469** | **+238** | **+557** | **+411** |

- **回答「為什麼不用 `fentry` 就好？」**：在高信噪比 `read` 實驗中，Baseline 一旦從函式入口（`+165–198 ns`）走入函式中段，不可模擬掛點開銷驟升至 **`+469 ns`**（+2.4× 斷崖）；而 **Uno-kprobe 讓函式中段任意指令（`+236–238 ns`）與函式入口 `kprobe [FTRACE]`（`+247 ns`）／`kprobe.multi`（`+240 ns`）幾乎無異**，與 BTF `fentry`（`+215 ns`）僅差 ~23 ns，卻換取了全核心 98% 指令級中段觀測能力。
- 原始資料：`results/hook_spectrum_rounds.csv`；圖表：`results/ebpf_hook_spectrum.png`。

### 7.3 漸進式 eBPF Handler 開銷歸因（`read` 高信噪比拆解與 `openat` RingBuf 現象）

在單一掛點上依序堆疊四階 eBPF handler（Δp50 over OFF，單位：ns）：

| Handler 階層 | `read` Base 2-trap | `read` Base 1-trap (`callq`) | `read` Uno 2-trap | `read` Uno 1-trap (`callq`) | 歸因判讀 |
|---|---:|---:|---:|---:|---|
| **1. `empty`（`return 0;`）** | **+421 ns** | **+269 ns** | **+119 ns** | **+117 ns** | **純探針觸發 + `get_kprobe()` + `bpf_prog_run`**：Uno 僅 117–119 ns（較雙次 trap 快 **3.5×**、較單次 trap 快 **2.3×**） |
| **2. `array`（`PERCPU_ARRAY++`）** | +423 ns（`+2`） | +276 ns（`+7`） | +120 ns（`+1`） | +118 ns（`+1`） | Per-CPU array 計數幾乎零成本（**+1–7 ns**） |
| **3. `cgroup_hash`（`cgid` + `PERCPU_HASH`）** | +463 ns（`+40`） | +303 ns（`+27`） | +235 ns（`+115`） | +231 ns（`+113`） | `bpf_get_current_cgroup_id()` + hash lookup 新增 **+27–115 ns** |
| **4. `ringbuf`（`pt_regs` + `ktime` + RingBuf）** | +579 ns（`+116`） | +399 ns（`+96`） | +467 ns（`+232`） | +469 ns（`+238`） | `read` 高頻連續到達使 consumer 保持甦醒，事件序列化與提交僅增 **+96–238 ns**（0 drops） |

- **`openat()` RingBuf 跨 vCPU 喚醒教訓**：在 `openat()` 上，Tiers 1–3 呈現完全一致的階層（`empty`: Base 2-trap `+436 ns` vs. Uno `+251–297 ns`；`cgroup_hash`: Base 2-trap `+645 ns` vs. Uno `+268–386 ns`）；但 Tier 4 `ringbuf` 因每次事件間隔約 5 µs、CPU 0 `ring_buffer__poll()` 在事件間隙進入 `epoll_wait` 休眠，導致預設 `bpf_ringbuf_submit(ev, 0)` 每次都觸發跨 vCPU `irq_work_queue()` IPI 喚醒，開銷暴增至 **`+22.8–27.4 µs`**（0 drops），將探針底層節省的數百 ns 稀釋逾百倍——凸顯生產環境 eBPF 工具必須搭配批次喚醒（`BPF_RB_NO_WAKEUP`）才能釋放 Uno-kprobe 效益。
- 原始資料：`results/handler_attribution_rounds.csv`；圖表：`results/ebpf_handler_attribution.png`。

---

## 8. 函式中段深度觀測、核心內直方圖與 Mini-Opensnoop RingBuf 串流（2026-12-09）

為展示 Uno-kprobe 無法被 `fentry`/`fexit` 或 tracepoint 取代的獨特定位——**函式中段任意指令（含內聯函式內部呼叫點）的低開銷深度觀測**——新增 [midfunc_common.h](file:///home/chia/VirtualFP/src/midfunc_common.h)、[midfunc_observe.bpf.c](file:///home/chia/VirtualFP/src/midfunc_observe.bpf.c)、[midfunc_loader.c](file:///home/chia/VirtualFP/src/midfunc_loader.c)、[open_workload.c](file:///home/chia/VirtualFP/src/open_workload.c) 與自動化管線 [run_midfunc_guest.sh](file:///home/chia/VirtualFP/scripts/run_midfunc_guest.sh)。採用無鎖 `BPF_MAP_TYPE_ARRAY`（`pid & 4095`）紀錄 in-flight 狀態以消除 `#BP` 中斷上下文 lockdep 鎖衝突，並於同編譯器控制組（`baseline-clang16` vs. `uno`）完成三大驗證與量測（全數 `status=OK`）。

### 8.1 三容器併發 VFS 內部路徑深度觀測（RCU Fast-Path vs. 內聯 `open_last_lookups` REF-Walk vs. `-ENOENT`）

在 `do_filp_open()` 第一次 `call path_openat`（`baseline-clang16`: `+0x9c`、`uno`: `+0xb0 [OPTIMIZED]`）透過 `PT_REGS_PARM1(ctx)`（`&nd`，`+0xc8` 偏移取得 `struct filename *`）與 `PT_REGS_PARM2(ctx)`（`struct open_flags *`）即時解析檔名與 flags；同時在**已被編譯器內聯進 `path_openat()` 的 `open_last_lookups()` 內**掛載 `call try_to_unlazy`（`baseline-clang16`: `path_openat+0x189`、`uno`: `path_openat+0x250 [OPTIMIZED]`）偵測中途 RCU→REF-walk 退化，並於 `kretprobe/do_filp_open` 檢查 `IS_ERR` 與寫入每容器 24-bucket `log2` 延遲直方圖：

| 容器（cgroup v2） | 解析檔名（核心中段讀取） | 解析 `open_flag` | 總開啟數 | RCU Fast-Path | Mid-Walk REF-Walk | 錯誤返回（`err_code`） | 核心內直方圖 p50（主峰區間） |
|---|---|---:|---:|---:|---:|---:|---|
| **Container A (`rcu_fast`)** | `/bench/fast_target` | `32768` (`O_RDONLY`) | 10,000 | **10,000 (100%)** | 0 | 0 (`0`) | **3,187 ns**（89.9% 落於 `[2µs, 4µs)`） |
| **Container B (`ref_fallback`)** | `/bench/create_ref` | `32834` (`O_CREAT\|O_RDWR`) | 5,000 | 0 | **5,000 (100%)** | 0 (`0`) | **12,575 ns**（93.5% 落於 `[8µs, 16µs)`，慢 4×） |
| **Container C (`err_enoent`)** | `/bench/missing_secret` | `32768` (`O_RDONLY`) | 3,000 | 3,000（快取負 dentry） | 0 | **3,000 (`-2 / ENOENT`)** | **6,588 ns**（82.2% 落於 `[4µs, 8µs)`） |

- **為何 `fentry`/`fexit` 做不到**：`open_last_lookups()` 已被編譯器內聯進 `path_openat()`，無獨立函式入口可掛；而 `fentry/try_to_unlazy` 會把所有正常 RCU 開檔結尾的 `complete_walk()` 也混入，唯有掛在 `path_openat+0x250`（Uno `[OPTIMIZED]`）的函式中段探針才能 100% 精準區分三種 VFS 內部路徑，同時以 Mini-Opensnoop RingBuf 無漏收（`18,000 / 18,000`，`0 drops`）串流回使用者空間。
- 原始資料：`results/evidence/midfunc_branch_demo_{baseline-clang16,uno}.json`；圖表：`results/midfunc_vfs_observability.png`。

### 8.2 核心內直方圖與 Mini-Opensnoop RingBuf 延遲／Drop-Rate 評估

1. **單容器延遲對照（5 輪 × 30,000 次 `openat()`，50 輪全數 `OK`、Δp50 over OFF）**：
   - `fentry + fexit` 核心內直方圖（無法辨識 RCU/REF）：Baseline **`+840 ns`** vs. Uno **`+717 ns`**。
   - `midfunc_hist`（3 條中段分支探針＋`kretprobe`＋檔名/flags 解析＋核心內 `log2` 直方圖，不開 RingBuf）：Baseline **`+709 ns`** vs. Uno **`+737 ns`**（完整 VFS 內部觀測幾乎與 `fentry+fexit` 同價）。
   - `midfunc_rb_batched`（加開 128-byte Mini-Opensnoop RingBuf，`BPF_RB_NO_WAKEUP` + 1 ms 批次消費，4 MB）：Baseline **`+822 ns`** vs. Uno **`+954 ns`**（僅增 ~113–217 ns，**`0 drops`**）。
   - `midfunc_rb_wakeup`（預設 `flag=0` 喚醒）：Baseline **`+23.6 µs`** vs. Uno **`+23.7 µs`**（`0 drops`）——直接驗證 **`BPF_RB_NO_WAKEUP` 將 RingBuf 延遲衝擊壓低逾 25×**。
2. **高頻雙容器 RingBuf 緩衝區壓力掃描（2 容器 × 50,000 = 100,000 筆 128-byte 事件，5 ms 批次輪詢，30 輪全數 `OK`）**：
   - `16 KB`：Baseline 掉包 **89.7%**（`227.7k ev/s`）、Uno **86.9%**（`175.9k ev/s`）
   - `64 KB`：Baseline 掉包 **59.1%**、Uno **49.3%**
   - **`256 KB` / `1 MB` / `4 MB`**：兩核心皆達 **0.0% 掉包**，穩定支撐 **177k–227k events/s** 完整 128-byte 容器開檔事件串流。
- 原始資料：`results/midfunc_obs_rounds.csv`、`results/ringbuf_drop_sweep.csv`、`results/midfunc_summary.json`；圖表：`results/midfunc_hist_and_ringbuf.png`。

---

## 9. 容器執行期安全代理（Mini-Tetragon 20 規則 ＋ `cgroup_bpf` 主動阻斷）（2026-12-09）

為驗證真實容器安全代理（多條中段規則＋主動管控）場景下 Uno-kprobe 的效益，新增 `src/runtime_security/`（[sec_common.h](file:///home/chia/VirtualFP/src/runtime_security/sec_common.h)、[runtime_sec.bpf.c](file:///home/chia/VirtualFP/src/runtime_security/runtime_sec.bpf.c)、[sec_loader.c](file:///home/chia/VirtualFP/src/runtime_security/sec_loader.c)、[sec_attacker.c](file:///home/chia/VirtualFP/src/runtime_security/sec_attacker.c)）與 [find_security_sites.py](file:///home/chia/VirtualFP/scripts/find_security_sites.py)、[run_secpmu_guest.sh](file:///home/chia/VirtualFP/scripts/run_secpmu_guest.sh)，跨 **5 大安全域（`FILE_OPEN`、`FILE_IO`、`EXECVE`、`PRIVILEGE`、`ESCAPE`）** 選定 20 條函式中段探針（Uno 全部 `opt=20/20 [OPTIMIZED]`，Baseline 全部 `opt=0/20`），並啟用 `CONFIG_CGROUP_BPF=y` 的 `SEC("cgroup/connect4")` 與 `SEC("cgroup_skb/egress")` 進行容器級網路主動攔截與封包稽核。

### 9.1 雙容器實戰攻防與主動阻斷驗證（Benign vs. Attacker）
- **Benign 容器（`cgroup_id=79`，未設封鎖）**：500 次正常 `openat`+`pread` 觸發 `5,504` 次規則檢查全於核心內靜默過濾（**`0 alerts`**），UDP 連線至 `127.0.0.1:8888` 與 `9999` 皆成功（`net_egress_pkts=2`、`88 B`）。
- **Attacker 容器（`cgroup_id=138`，`cgroup/connect4` 封鎖 port `9999`）**：精準觸發並透過 RingBuf 回收全部 **6 筆安全事件（`0 drops`）**：
  - `SENSITIVE_FILE_OPEN` × 2（`/etc/shadow`、`/bench/secret_key`）
  - `PROCESS_EXECVE` × 1（`bprm_execve` 中段）
  - `CRED_COMMIT_PRIV` × 1（`commit_creds` 中段）
  - `CONTAINER_ESCAPE` × 1（`path_mount`/`ksys_unshare` 中段）
  - `CGROUP_CONNECT4_BLOCK` × 1（連線 `:8888` 放行，連線 **`:9999` 被 `cgroup/connect4` 主動回傳 `0` → `-EPERM` (`errno=1`) 攔截**，封包未流出 egress）。
  - *註：若於核心另啟 `CONFIG_BPF_LSM=y` 並於開機參數加入 `lsm=...,bpf`，同一份 `sec_policies` cgroup map 可無縫延伸至 `SEC("lsm/file_open")` 實作檔案讀取主動阻斷。*

### 9.2 Mini-Tetragon 多規則擴展效能（`0 / 6 / 12 / 20` 規則，80 輪全數 `OK`、`0` 誤報）

| 良性工作負載 | 核心 | `0` 規則 | `6` 規則 | `12` 規則 | `20` 規則（全開） | 全開 20 規則對比 |
|---|---|---:|---:|---:|---:|---|
| **`read()`** | `baseline-clang16` (`opt=0/N`) | 369 ns | 364 ns | 2,636 ns | 2,647 ns | Uno 快 **-978 ns（-36.9%）** |
| **`read()`** | `uno` (`opt=N/N [OPTIMIZED]`) | 437 ns | 428 ns | **1,690 ns** | **1,669 ns** | |
| **`openat()`** | `baseline-clang16` (`opt=0/N`) | 3,866 ns | 6,640 ns | 6,609 ns | 6,632 ns | Uno 在 6/12/20 規則**全面領先絕對延遲**（`-54` 至 `-365 ns`） |
| **`openat()`** | `uno` (`opt=N/N [OPTIMIZED]`) | 4,476 ns | **6,511 ns** | **6,244 ns** | **6,578 ns** | |

- 原始資料：`results/runtime_sec_scaling.csv`、`results/evidence/sec_demo_{baseline-clang16,uno}.json`；圖表：`results/runtime_security_tetragon.png`。

---

## 10. eBPF + Intel Icelake 硬體 vPMU 靜態成本微架構診斷（2026-12-09）

利用本機 QEMU/KVM Guest 內建之 Intel Icelake vPMU（8 通用＋3 固定計數器，`enabled_mask=0x3f` 全 6 組硬體計數器開啟、`exclude_user=1, exclude_hv=1` 鎖定純 Ring-0 核心執行），透過 `src/pmu_diagnosis/`（[pmu_diag.bpf.c](file:///home/chia/VirtualFP/src/pmu_diagnosis/pmu_diag.bpf.c) + [pmu_loader.c](file:///home/chia/VirtualFP/src/pmu_diagnosis/pmu_loader.c)）以 `BPF_MAP_TYPE_PERF_EVENT_ARRAY` ＋ `bpf_perf_event_read_value()` 在 `raw_tp/sys_enter` 與 `raw_tp/sys_exit` 精準量測未掛探針之 5 種 Syscall 微架構指標（3 輪 × 20,000 次，30 輪全數 `OK`）：

| Syscall（未掛探針） | 退休核心指令數（Base → Uno） | L1-Icache Misses（Base → Uno） | iTLB Misses（Base → Uno） | Branch Misses 變化 | 核心 IPC（Base → Uno） | 核心 Cycles 增幅 |
|---|---:|---:|---:|---:|---:|---:|
| **`getpid`** | 5,602 → 7,570（**+35.1%**） | 765.5 → 937.2（**+22.4%**） | 4.10 → 5.03（**+22.6%**） | +2.8% | 0.73 → 0.90 | **+9.3%** |
| **`read`** | 7,823 → 10,205（**+30.4%**） | 899.3 → 1,131.8（**+25.8%**） | 5.51 → 7.71（**+40.0%**） | +5.1% | 0.82 → 0.98 | **+11.2%** |
| **`statx`** | 25,480 → 32,231（**+26.5%**） | 1,503.0 → 1,778.7（**+18.3%**） | 19.14 → 19.22（+0.4%） | -8.8% | 1.17 → 1.44 | +1.4% |
| **`openat`** | 50,287 → 63,956（**+27.2%**） | 1,798.7 → 2,294.3（**+27.6%**） | 28.82 → 30.24（**+4.9%**） | -1.3% | 1.48 → 1.68 | **+13.7%** |
| **`mmap+munmap`** | 166,849 → 209,976（**+25.8%**） | 2,354.0 → 3,424.9（**+45.5%**） | 39.50 → 50.55（**+28.0%**） | -1.4% | 1.97 → 2.14 | **+15.4%** |

- **微架構歸因結論**：
  1. **直接證實 5-byte NOP 額外執行量**：Uno 跨 5 種 Syscall 穩定多退休 **+25.8% 至 +35.1%** 的核心指令（`openat` 每次多執行 `13,669` 條、`mmap+munmap` 多執行 `43,127` 條），而 Branch Misses 幾乎不變（`-8.8%` 至 `+5.1%`），排除分支預測退化。
  2. **直接證實程式碼膨脹造成 I-Cache / iTLB 壓力**：`.text` 膨脹 `+16.6%`（熱函式達 `+50%`）導致 L1-Icache misses 全面上升 **+18.3% 至 +45.5%**、iTLB misses 上升至 **+40.0%**。
  3. **高 IPC 下的淨週期代價**：Intel Icelake 前端能以較高 IPC（`+9%–24%`）快速吞吐 5B NOP，使總週期增幅低於指令數增幅，但 L1-Icache/iTLB miss 與前端取指頻寬壓力仍造成 **+9.3% 至 +15.4%** 的純核心週期開銷，與 Mini-LEBench 的端到端 `+18.1%` 靜態成本高度吻合。
- 原始資料：`results/pmu_static_diagnosis.csv`、`results/secpmu_summary.json`；圖表：`results/pmu_static_cost_diagnosis.png`。

---

## 11. 完整 17 張視覺化圖表索引

1. `results/microbench_comparison.png` — 階段 1 空 handler 微基準（QEMU/KVM `15.4×` vs. 論文實體機 `10.2×`）
2. `results/compile_to_runtime_mechanism.png` — Compile-time LLVM MIR Pass → Runtime eBPF Attach 與 GDB 活體改寫流程
3. `results/kprobe_coverage.png` — 全核心 `.text` 與 VFS 掛點覆蓋率（`78.9% → 98.0%`、838k 個 5-byte NOP）
4. `results/container_counts.png` — 階段 3 容器 A/B cgroup v2 計數 100% 精準對帳
5. `results/syscall_latency.png` — 階段 4 單掛點 A0/A1/B0/B1 延遲與追蹤增量總覽
6. `results/latency_distribution_and_rounds.png` — 200 萬筆樣本 eCDF 與逐輪配對雜訊檢定（`p = 0.94`）
7. `results/static_cost_tradeoff.png` — 三方程式碼膨脹與靜態成本拆解（`clang-18` vs. `clang-16` vs. `Uno`）
8. `results/multiprobe_scaling.png` — 0 / 1 / 3 / 5 掛點 eBPF 延遲擴展曲線（`callq` 單次模擬 trap）
9. `results/multicontainer_throughput.png` — 2 / 4 容器併發吞吐量與追蹤降幅比較
10. `results/mini_lebench_static.png` — 7 種 syscall 未掛探針靜態開銷（Mini-LEBench）
11. `results/nonemul_short_syscall_scaling.png` — 極短 syscall（`getpid`、`read`）與 `openat` 不可模擬雙次陷阱多探針擴展及反超交叉點
12. `results/ebpf_hook_spectrum.png` — 完整 eBPF Hook 效能光譜（`raw_tp` / `tp` / `fentry` / `kprobe+0` / `kprobe.multi` / 中段 `callq` & `non-emul`）
13. `results/ebpf_handler_attribution.png` — 漸進式 eBPF Handler 開銷歸因（`empty` → `array` → `cgroup_hash` → `ringbuf`）
14. `results/midfunc_vfs_observability.png` — 三容器併發 VFS 中段路徑分流（RCU Fast-Path / 內聯 `open_last_lookups` REF-Walk / `-ENOENT`）與核心內 `log2` 延遲直方圖
15. `results/midfunc_hist_and_ringbuf.png` — 核心內直方圖與 Mini-Opensnoop RingBuf 延遲（`BPF_RB_NO_WAKEUP` vs. 預設喚醒）及 16 KB–4 MB 高頻掉包率曲線
16. `results/runtime_security_tetragon.png` — Mini-Tetragon 20 條中段安全規則擴展曲線與 `cgroup/connect4` 主動阻斷攻防矩陣
17. `results/pmu_static_cost_diagnosis.png` — Intel Icelake 硬體 vPMU 微架構診斷（退休 5B NOP 指令數、L1-Icache Misses 與核心 IPC）
