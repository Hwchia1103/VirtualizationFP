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

## 7. 完整 10 張視覺化圖表索引

1. `results/microbench_comparison.png` — 階段 1 空 handler 微基準（QEMU/KVM `15.4×` vs. 論文實體機 `10.2×`）
2. `results/compile_to_runtime_mechanism.png` — Compile-time LLVM MIR Pass → Runtime eBPF Attach 與 GDB 活體改寫流程
3. `results/kprobe_coverage.png` — 全核心 `.text` 與 VFS 掛點覆蓋率（`78.9% → 98.0%`、838k 個 5-byte NOP）
4. `results/container_counts.png` — 階段 3 容器 A/B cgroup v2 計數 100% 精準對帳
5. `results/syscall_latency.png` — 階段 4 單掛點 A0/A1/B0/B1 延遲與追蹤增量總覽
6. `results/latency_distribution_and_rounds.png` — 200 萬筆樣本 eCDF 與逐輪配對雜訊檢定（`p = 0.94`）
7. `results/static_cost_tradeoff.png` — 三方程式碼膨脹與靜態成本拆解（`clang-18` vs. `clang-16` vs. `Uno`）
8. `results/multiprobe_scaling.png` — 0 / 1 / 3 / 5 掛點 eBPF 延遲擴展曲線與每掛點斜率
9. `results/multicontainer_throughput.png` — 2 / 4 容器併發吞吐量與追蹤降幅比較
10. `results/mini_lebench_static.png` — 7 種 syscall 未掛探針靜態開銷（Mini-LEBench）
