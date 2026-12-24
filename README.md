# 以 eBPF 評測 Trapless Kernel Probes（Uno-kprobe）於容器觀測、執行期安全與漏洞緩解之實證研究

> **Artifact Evaluation & Reproducibility Repository**  
> 本專案在 x86-64 QEMU/KVM 環境下，透過 6 套模組化 eBPF 套件、3 顆 Linux `6.3.6` 核心、逾 1,000 輪自動化容器基準量測、Intel Icelake 硬體 vPMU 微架構診斷，以及原始碼級漏洞審計與緩解實測，全面比較原版 Linux Kprobes（`CONFIG_OPTPROBES`）與編譯期免陷阱 **Uno-kprobe**（`CONFIG_KPROBES_NOP_OPT`，USENIX ATC '24）之真實系統取捨。

---

## 摘要（Abstract）

基於 `kprobes` 與 eBPF 的動態核心插樁（Dynamic Kernel Instrumentation）是現代雲原生觀測與執行期安全代理的核心基礎；然而在原版 x86-64 Linux 中，受限於指令 Boosting 限制與 5-byte `0xe9` Jump-Optimization 條件，全核心 `.text` 仍有 **48.60%** 的指令無法免陷阱（Trapless）執行。**Uno-kprobe**（Jia et al., USENIX ATC '24）透過編譯期 LLVM MIR Pass（`X86KprobeOpt`）選擇性插入 5-byte `NOP` 槽位（`0f 1f 44 00 08`），並於執行期將其改寫為 `call kprobe_nop_tramp`，藉此消除軟體斷點（`int3` / `#BP`）與硬體單步（`#DB`）陷阱。

既有文獻主要聚焦於實體機空 Handler Microbenchmark 與間接呼叫 KCFI，對於 **容器化 eBPF 工作負載**（涵蓋每容器 cgroup v2 Map 查找、RingBuf 串流、靜態程式碼膨脹與函式中段掛點）下的端到端系統取捨仍缺乏完整實證。本專案建置了一套完全可重現的 x86-64 QEMU/KVM Artifact，包含嚴格排除編譯器版本干擾的三核心對照矩陣（`baseline` Clang-18、`baseline-clang16` 未修改 Clang-16.0.6、`uno` 修改版 Clang-16.0.5）以及 **6 大模組化 eBPF 工具套件**（`src/`）。主要研究貢獻與實測發現如下：

- **研究動機量化與機制驗證**：逐條解碼 Linux `6.3.6` `.text` 共 `2,853,694` 條真實函式指令，證實原版 Linux 僅 **51.40%** 指令可免陷阱（`20.04%` Boost-Only + `28.56%` Non-Boostable）。於同一函式 `__x64_sys_pread64()` 內實測 5 種最佳化狀態呈現 **`1.0× → 2.4× → 2.8× → 4.3×`** 延遲斷崖（`+101 ns` 至 `+437 ns`）；Uno-kprobe 將全部 5 狀態皆化為 `[OPTIMIZED]` 並壓平至 **`+114–123 ns`**，全核心 Trapless 覆蓋率亦躍升至 **95.87%**（含基本塊尾端共插入 `838,082` 個 5-byte NOP，總覆蓋率達 **98.03%**）。
- **同編譯器靜態成本拆解與硬體 vPMU 微架構診斷**：以未修改官方 `baseline-clang16` 排除編譯器版本變因後，證實 Uno-kprobe 的 `+16.6%` `.text` 膨脹（熱函式 `path_openat()` 達 `+50.0%`）與跨 7 種未掛探針 Syscall 平均 **`+18.1%`**（`+10.4%` 至 `+23.3%`）的靜態延遲稅，100% 源自 5-byte NOP 插入。純 Ring-0 Intel Icelake vPMU 計數器進一步證實 Uno 多退休 **`+25.8%–35.1%`** 核心指令、L1-Icache misses 暴增 **`+18.3%–45.5%`**、iTLB misses 上升至 **`+40.0%`**，最終轉化為 **`+9.3%–15.4%`** 淨核心 Cycles 開銷。
- **指令可模擬性分水嶺與端到端反超交叉點**：在單次陷阱的可模擬 `callq` 掛點上，受限於真實 eBPF Handler 固定成本（約 `300–350 ns/probe`），Uno 於 5 掛點內尚無法抵銷靜態稅；但在 **不可模擬雙次陷阱（`#BP + #DB`）指令**（`0xc1`/`0xf6`/`0xf7`）上，Uno 每掛點穩定節省 **`~200 ns/probe`（`1.61–1.87×`）**，使 `getpid()`（`-28.1%` / `-35.6%`）與 `read()`（`-20.9%` / `-37.8%`）在 **`N = 1`** 即絕對反超，高靜態稅的 `openat()` 亦於 **`N* ≈ 4.33`**（`N = 5` 時 `-196 ns`）正式交叉反超。
- **完整 eBPF Hook 光譜、內聯函式中段觀測與主動安全代理**：Uno-kprobe 將任意函式中段掛點開銷（`read()` 上 `+236–238 ns`）壓平至距入口專用 BTF `fentry`（`+215 ns`）僅 **`~23 ns`**，並成功掛載於已被編譯器內聯之 `open_last_lookups()`（`path_openat+0x250 [OPTIMIZED]`），100% 精準區分三容器 RCU Fast-Path（`3.2 µs`）、REF-Walk 退化（`12.6 µs`）與 `-ENOENT`（`6.6 µs`），累計 `18,000/18,000` 事件 `0` 掉包。配合 `BPF_RB_NO_WAKEUP`（緩衝區 `≥256 KB`），RingBuf 跨 vCPU 喚醒延遲大降 **`>25×`**（`+23.6 µs → +822–954 ns`）且於 `177k–227k ev/s` 達成 `0.0%` 掉包。在 20 規則 Mini-Tetragon 安全代理＋`cgroup/connect4` 主動 `-EPERM` 阻斷下，Uno 達成 `20/20 [OPTIMIZED]`、`0` 誤報、`6/6` 攻擊事件捕獲，且 `read()` 快 **`-36.9%`**、`openat()` 於 6–20 規則全面領先。
- **原始碼級漏洞審計與 eBPF 縱深防禦緩解**：審計上游 `nop-opt.c`/`nop-opt_64.S` 揭露四項真實漏洞：（1）`do_nop_opt()`（平均 `55.1 µs`）與 `undo_nop_opt()`（平均 `62.4 µs`，最高 `120.5 µs`）存在 TOCTOU 切換盲窗，導致併發空窗內 **`27/27`（100%）** 呼叫全被單層 Uno 漏接；（2）`kprobe_nop_tramp` 缺少 `CLAC`，導致 `STAC..CLAC` 區間內 **`10,073/10,073`（100%）** 探針在 `EFLAGS.AC=1`（SMAP 關閉）下執行；（3）`can_nop_opt()` 未檢查函式內直接分支跳轉，全核心掃出 **`1,047`** 個繞過位點；（4）`/sys/kernel/debug/kprobes/blacklist` 漏列 `kprobe_nop_tramp`。透過 `src/uno_vuln_guard/`，雙層 `fentry` 補抓達 **`27/27`（100%）**、SMAP fail-closed 自保與黑名單守衛全面生效，全套防護僅增 **`+72 ns`（`+1.5%`）**。

---

## 目錄（Table of Contents）

1. [研究背景與動機（Overview & Motivation）](#1-研究背景與動機overview--motivation)
2. [專案結構（Repository Structure）](#2-專案結構repository-structure)
3. [實驗環境與核心設定（Experimental Environment & Setup）](#3-實驗環境與核心設定experimental-environment--setup)
4. [Artifact 完整重現指南（Artifact Reproduction Guide）](#4-artifact-完整重現指南artifact-reproduction-guide)
   - [5 分鐘互動式實機 Demo 腳本與展示項目](#步驟-55-分鐘互動式實機-demo-腳本與展示項目interactive-live-demo)
5. [實驗結果與關鍵發現（Experimental Results & Key Findings）](#5-實驗結果與關鍵發現experimental-results--key-findings)
   - [RQ1：Linux 最佳化限制、Microbenchmark 與活體機制驗證](#rq1linux-最佳化限制microbenchmark-與活體機制驗證)
   - [RQ2：同編譯器靜態成本拆解與硬體 vPMU 微架構診斷](#rq2同編譯器靜態成本拆解與硬體-vpmu-微架構診斷)
   - [RQ3：端到端容器擴展性與不可模擬指令反超交叉點](#rq3端到端容器擴展性與不可模擬指令反超交叉點)
   - [RQ4：完整 eBPF Hook 效能光譜與漸進式 Handler 歸因](#rq4完整-ebpf-hook-效能光譜與漸進式-handler-歸因)
   - [RQ5：函式中段 VFS 深度觀測、RingBuf 調校與 Mini-Tetragon 安全代理](#rq5函式中段-vfs-深度觀測ringbuf-調校與-mini-tetragon-安全代理)
   - [RQ6：Uno-kprobe 原始碼漏洞審計與 eBPF 縱深防禦緩解](#rq6uno-kprobe-原始碼漏洞審計與-ebpf-縱深防禦緩解)
   - [實務追蹤機制選型矩陣](#實務追蹤機制選型矩陣)
6. [完整 19 張實驗圖表索引（Artifact Figure Index）](#6-完整-19-張實驗圖表索引artifact-figure-index)
7. [研究限制與效度威脅（Limitations & Threats to Validity）](#7-研究限制與效度威脅limitations--threats-to-validity)
8. [參考文獻與引用格式（References & Citation）](#8-參考文獻與引用格式references--citation)
9. [AI 工具使用聲明（AI Usage Disclosure）](#9-ai-工具使用聲明ai-usage-disclosure)

---

## 1. 研究背景與動機（Overview & Motivation）

Linux x86-64 `kprobes` 仰賴兩項既有最佳化機制來降低軟體斷點（`int3` / `#BP`）與硬體單步執行（`#DB`）之例外開銷：

1. **Boosting（`can_boost()`）**：將被插樁的原始指令複製至可執行槽位進行 Out-of-Line 執行並直接跳回，藉此消除第二次（`#DB`）單步陷阱。然而所有修改 `%rip` 的控制流指令（`call`、`jmp`、`jcc`、`ret`）、Grp 2/3/4/5 ad-hoc 排除指令以及 `__ex_table` 例外表指令皆無法 Boost。
2. **Jump-Optimization（`CONFIG_OPTPROBES`、`can_optimize()`）**：以 5-byte 相對跳轉指令 `0xe9 jmp` 覆寫原指令並導向 Detour Buffer，進一步消除第一次（`#BP`）斷點陷阱。但 `optprobe` 嚴格相依於 Boosting，且必須透過 `copy_optimized_instructions()` 確保連續 5-byte 視窗內不跨過基本塊跳躍目標（Basic-Block Jump Target）、不覆蓋後續不可 Boost 指令，且所在函式不得包含間接跳躍或 `__ex_table` 條目。

**Uno-kprobe** 於編譯期打破此相依限制：修改版 LLVM 的 `X86KprobeOpt` Pass 在不可 Boost 指令與基本塊尾端正前方插入 5-byte 特定編碼 `NOP`（`0f 1f 44 00 08`，`nopl 0x8(%rax,%rax)`）。執行期於 `addr` 掛載 Kprobe 時，核心將 `addr - 5` 處的 5-byte NOP 改寫為 `e8 <rel32>`（`call kprobe_nop_tramp`），同時完整保留 `addr` 處的原始指令。

本 Artifact 針對 Uno-kprobe 部署於 **真實容器化 eBPF 場景** 時的四項關鍵系統問題進行實證研究：
- 原版 Linux 的 Boosting 與 Jump-Optimization 究竟在哪些指令上失效，並在同函式實機量測下造成多大的延遲斷崖？
- 全核心插入約 83.8 萬個 5-byte NOP 在未掛探針時付出多少靜態代價？排除編譯器版本干擾後的硬體微架構歸因為何？
- 在何種指令型態、探針密度與 eBPF Handler 複雜度下，Uno-kprobe 能在端到端絕對延遲上真正反超原版 Kprobes？與入口專用 `fentry`、`kprobe.multi` 及 Tracepoints 相比又居於何種定位？
- 上游 `nop-opt` 實作是否存在尚未揭露的安全或穩定性缺陷，又能否以極低代價的 eBPF 模組達成執行期偵測與緩解？

---

## 2. 專案結構（Repository Structure）

```text
.
├── Dockerfile.uno-build          # 低記憶體 Release 版外層建置映像（編譯修改版 LLVM X86KprobeOpt 與核心工具）
├── Dockerfile.bench              # 離線容器基準映像（busybox + static syscall_bench）
├── Dockerfile.guest              # 共用 QEMU Guest Rootfs（Ubuntu 24.04 + Docker + libbpf）
├── Dockerfile.plot               # 可重現 Python / Matplotlib / SciPy 繪圖環境映像
├── src/                          # 6 大模組化 eBPF 與 Userspace C 套件（頂層 Makefile 統一編譯）
│   ├── Makefile                  # 統一建置全部 6 個模組（`make -C src all`）
│   ├── core_bench/               # 7 種 Syscall 基準壓測與單點／多掛點 cgroup v2 Kprobe 追蹤器
│   ├── hook_spectrum/            # 7 類 eBPF Hook 效能光譜與 4 階漸進式 Handler 開銷拆解
│   ├── midfunc_observe/          # 內聯 VFS 路徑分流觀測、核心內 log2 直方圖與 Mini-Opensnoop RingBuf
│   ├── runtime_security/         # Mini-Tetragon 20 條中段安全規則與 cgroup/connect4 主動網路阻斷
│   ├── pmu_diagnosis/            # 純 Ring-0 Intel vPMU（PERF_EVENT_ARRAY）靜態成本微架構診斷
│   └── uno_vuln_guard/           # TOCTOU 雙層 fentry 兜底、SMAP AC=1 Fail-Closed 自保與分支繞過黑名單守衛
├── scripts/                      # 自動化核心建置、掛點掃描、QEMU Guest 編排與繪圖管線腳本
│   ├── build_kernels.sh          # 獨立建置 baseline（clang-18）、baseline-clang16 與 uno 三顆核心
│   ├── build_guest_rootfs.sh     # 建置 guest/rootfs.ext4 與離線容器映像檔
│   ├── verify_probe*.sh          # vmlinux 靜態反組譯與活體 QEMU/GDB 記憶體位元組驗證
│   ├── analyze_kprobe_coverage.py / analyze_linux_opt_limits.py
│   ├── find_{multiprobe,nonemul,midfunc,security}_sites.py
│   ├── run_{all_experiments,extended,blindspot,midfunc,secpmu,linux_opt,uno_vuln}_*.sh
│   ├── run_demo.sh / run_demo_guest.sh / demo_table.py  # 5 分鐘互動式 Demo 執行器與終端機表格渲染器
│   └── plot*.py                  # 產出全部 19 張視覺化圖表與統計摘要 JSON
└── results/                      # 完整實驗證據：原始 Log、輪次 CSV、統計摘要 JSON、活體 GDB 紀錄與 19 張圖表
    ├── *.png                     # 19 張完整實驗圖表（詳見第 6 節索引）
    ├── *.csv / *.json / *.log    # 各階段輪次資料集、統計摘要與完整管線執行紀錄
    ├── evidence/                 # 反組譯、活體 GDB 記憶體轉儲、kprobes/list 證明、安全與漏洞實測 JSON
    └── raw/                      # 逐輪原始 Syscall 延遲 CSV（逾 200 萬筆樣本）與 BPF 計數快照
```

*(註：未修改之上游論文 Artifact `atc24-uno-kprobe/`（commit `c026cf9aeae217e28d857aebd4a5d15110d83608`）、核心編譯輸出 `build/` 與 Guest 磁碟映像 `guest/` 均透過 `.gitignore` 排除，可依第 4 節步驟完整重建。)*

---

## 3. 實驗環境與核心設定（Experimental Environment & Setup）

| 項目 | 設定值 |
|---|---|
| **主機環境（Host）** | Acer Nitro 5，WSL2（`Linux 6.18.58.1-microsoft-standard-WSL2 x86_64`），4 vCPUs，15 GiB RAM（`.wslconfig` `memory=16GB`），4 GiB Swap |
| **虛擬化與 QEMU 設定** | KVM 硬體加速（`-machine accel=kvm -cpu host -smp 2 -m 2048`），TSC 頻率約 `2303.998 MHz`；向 Guest 暴露 Intel Icelake 硬體 vPMU（8 通用＋3 固定計數器） |
| **共用 Guest Rootfs 與容器** | `guest/rootfs.ext4`（Ubuntu 24.04 + `docker.io 29.1.3` + `containerd 2.2.1` + `runc 1.3.4` + `libbpf1 1.3.0`），每次開機均採 QEMU `snapshot=on` 還原乾淨狀態；Guest 內 `dockerd` 採 `overlay2` on `ext4` 與統一 **cgroup v2**（`/sys/fs/cgroup/docker/<cid>`），容器使用同一離線映像 `virtualfp-bench:latest` |
| **上游 Artifact 版本** | `hardos-ebpf-fuzzing/atc24-uno-kprobe` @ `c026cf9aeae217e28d857aebd4a5d15110d83608`（原始程式碼未修改） |
| **核心 1：`baseline`（Clang-18）** | Linux `6.3.6`（`build/baseline/`），Ubuntu Clang `18.1.3` / LLD `18.1.3`；關閉 `CONFIG_KPROBES_NOP_OPT`，啟用 `CONFIG_OPTPROBES=y`、`CONFIG_CFI_CLANG=y` |
| **核心 2：`baseline-clang16`（控制組）** | Linux `6.3.6`（`build/baseline-clang16/`），未修改官方 Ubuntu Clang `16.0.6` / LLD `16.0.6`；關閉 `CONFIG_KPROBES_NOP_OPT`，啟用 `CONFIG_OPTPROBES=y`、`CONFIG_CFI_CLANG=y`（排除 Clang 16 vs. 18 編譯器版本干擾） |
| **核心 3：`uno`（Uno-kprobe）** | Linux `6.3.6`（`build/uno/`），作者修改版 Clang `16.0.5` / LLD `16.0.5`（含 `X86KprobeOpt` Pass）；啟用 `CONFIG_KPROBES_NOP_OPT=y`、`CONFIG_OPTPROBES=y`、`CONFIG_CFI_CLANG=y` |
| **三核心共用設定選項** | `CONFIG_BPF=y`、`CONFIG_BPF_SYSCALL=y`、`CONFIG_BPF_JIT=y`、`CONFIG_BPF_EVENTS=y`、`CONFIG_CGROUP_BPF=y`、`CONFIG_DEBUG_INFO_BTF=y`、`CONFIG_KPROBES=y`、`CONFIG_OPTPROBES=y`、`CONFIG_KPROBES_ON_FTRACE=y`、`CONFIG_KPROBE_EVENTS=y`、`CONFIG_FPROBE=y`、`CONFIG_HAVE_FENTRY=y`、`CONFIG_TRACEPOINTS=y`、`CONFIG_PERF_EVENTS=y`、`CONFIG_OVERLAY_FS=y`、`CONFIG_EXT4_FS=y`、`CONFIG_PROC_KCORE=y` |

---

## 4. Artifact 完整重現指南（Artifact Reproduction Guide）

以下指令依執行環境標註 **`[Host]`**（具備 Docker 與 `/dev/kvm` 的主機端）或 **`[Builder Container]`**（`uno-kprobe:latest` 建置容器內）。

### 步驟 0：取得上游 Artifact 並建置工具鏈與 Guest 環境

**`[Host]`** 下載指定版本的上游 `atc24-uno-kprobe`，並建置低記憶體 `Release` 版外層建置映像（`Dockerfile.uno-build`）、共用 Guest Rootfs 與繪圖映像：
```bash
git clone https://github.com/hardos-ebpf-fuzzing/atc24-uno-kprobe.git
git -C atc24-uno-kprobe checkout --detach c026cf9aeae217e28d857aebd4a5d15110d83608

# 建置修改版 LLVM + Linux 核心建置映像（適用 16 GB RAM 環境）
CMAKE_BUILD_PARALLEL_LEVEL=2 docker build --progress=plain \
  -f Dockerfile.uno-build -t uno-kprobe:latest atc24-uno-kprobe 2>&1 | tee uno-build.log

# 編譯 eBPF 模組並建立 guest/rootfs.ext4 與繪圖映像
./scripts/build_guest_rootfs.sh
docker build -f Dockerfile.plot -t virtualfp-plot:latest .
```

若需單獨編譯 `src/` 下全部 6 套 eBPF 與 Userspace 模組（需具備 `clang`、`gcc`、`libbpf-dev`、`libelf-dev`、`zlib1g-dev`）：
```bash
make -C src all
```

### 步驟 1：建置三顆核心並重現作者 Microbenchmark

**`[Host]`** 啟動外層建置容器並掛載 `/dev/kvm`：
```bash
docker run --rm -it --device=/dev/kvm -e TERM=xterm -v "$PWD:/work" uno-kprobe:latest bash
```

**`[Builder Container]`** 依序建置 `baseline`、`uno` 與 `baseline-clang16` 三顆核心，並執行上游空 Handler Microbenchmark（`kprobe_example.ko`）：
```bash
JOBS=3 /work/scripts/build_kernels.sh all
JOBS=3 /work/scripts/build_kernels.sh baseline-clang16
/work/scripts/run_microbench.sh
```
*預期輸出*：`build/{baseline,baseline-clang16,uno}/{bzImage,vmlinux}`、`results/microbench_{baseline,uno}.log`、`results/microbench_summary.json`。

### 步驟 2：反組譯驗證與活體 QEMU/GDB 掛點記憶體證據

**`[Builder Container]`** 針對 `do_filp_open()` 內第一次 `call path_openat` 進行靜態反組譯與活體 GDB 記憶體查驗（比對 `0xcc (int3)` vs. `e8 ... (call kprobe_nop_tramp)`）：
```bash
/work/scripts/verify_probe.sh do_filp_open path_openat
/work/scripts/verify_probe_runtime.sh baseline do_filp_open openat
/work/scripts/verify_probe_runtime.sh uno do_filp_open openat
```
*預期輸出*：`results/evidence/disasm_*_do_filp_open.txt`、`results/evidence/gdb_runtime_*.txt`、`results/evidence/runtime_probe_verify_*.json`。

### 步驟 3：基礎容器計數正確性與端到端延遲量測（Stages 3–4）

**`[Builder Container]`** 執行容器 A（10k 次）／B（50k 次）cgroup v2 計數驗證，以及 10 輪交錯 OFF/ON 端到端 `openat()` 延遲量測（每輪 50,000 次、固定 CPU 1）：
```bash
/work/scripts/run_all_experiments.sh stage3
ROUNDS=10 BENCH_ITERS=50000 CPU_ID=1 /work/scripts/run_all_experiments.sh stage4
```

**`[Host]`** 產出基礎與延伸視覺化圖表：
```bash
docker run --rm -u "$(id -u):$(id -g)" -v "$PWD:/work" virtualfp-plot:latest \
  python3 /work/scripts/plot.py --results-dir /work/results
```

### 步驟 4：延伸控制組、進階 eBPF、研究動機與漏洞防護全自動管線

**`[Host]`** 各專題實驗管線皆支援一鍵自動執行（含 Guest 實測、資料彙整與繪圖）：
```bash
# 1. 延伸控制組實驗：clang-16 控制核心、全核心覆蓋率掃描、callq 多探針、
#    2/4 容器吞吐量與 7 種 Syscall Mini-LEBench（116 輪 → 圖 3、7–10）
./scripts/run_extended_pipeline.sh

# 2. 評測盲點管線：不可模擬雙次陷阱擴展、7 類 eBPF Hook 光譜與 4 階 Handler 歸因（430 輪 → 圖 11–13）
./scripts/run_blindspot_pipeline.sh

# 3. 函式中段 VFS 深度觀測、核心內 log2 直方圖與 Mini-Opensnoop RingBuf 壓力掃描（80 輪 → 圖 14–15）
./scripts/run_midfunc_pipeline.sh

# 4. Mini-Tetragon 20 規則安全代理＋cgroup/connect4 主動阻斷與 Intel vPMU 診斷（110 輪 → 圖 16–17）
./scripts/run_secpmu_pipeline.sh

# 5. 研究動機實測：Linux Boosting 與 Jump-Optimization 靜態缺口＋實機 5 階斷崖（110 輪 → 圖 18）
python3 ./scripts/analyze_linux_opt_limits.py "$PWD"
./scripts/run_linux_opt_pipeline.sh run
./scripts/run_linux_opt_pipeline.sh plot

# 6. Uno-kprobe 原始碼漏洞審計與 eBPF 縱深防禦緩解實測（圖 19）
./scripts/run_uno_vuln_pipeline.sh run
./scripts/run_uno_vuln_pipeline.sh plot
```

### 步驟 5：5 分鐘互動式實機 Demo 腳本與展示項目（Interactive Live Demo）

為方便於口試或簡報現場快速展示本系統所有實作功能，專案提供獨立的互動式 Demo 工具鏈（[scripts/run_demo.sh](scripts/run_demo.sh)、[scripts/run_demo_guest.sh](scripts/run_demo_guest.sh) 與 [scripts/demo_table.py](scripts/demo_table.py)）：

- **結果完全隔離**：Demo 執行期間僅唯讀讀取 `results/evidence/` 靜態掛點清單，所有即時 JSON/CSV 與 QEMU console log 均寫入 `build/demo_out/`，**絕不覆蓋 `results/` 內既有完整實驗資料**。
- **終端機表格化輸出**：預設自動收斂冗長的核心開機 `dmesg` 與 Docker 映像載入進度，待 Guest 執行完畢後立即以中英文對齊之 Unicode 框線＋ANSI 配色表格呈現核心指標與講解重點（建議終端機寬度 ≥ 110 字元）。

#### 常用操作指令（`[Host]`）

```bash
# 一鍵依序展示完整 5 段主流程（每段結束按 Enter 繼續，實機總執行耗時約 70 秒）
./scripts/run_demo.sh all

# 連續執行不暫停
./scripts/run_demo.sh all --no-pause

# 單獨執行特定展示項目（part1 | part2 | part2-opt | part3 | part4 | part5）
./scripts/run_demo.sh part4

# 不重跑 QEMU，直接從上次 build/demo_out/ 結果即時重繪表格（適合預覽排版／字體大小）
./scripts/run_demo.sh part4 --replay

# 顯示完整 QEMU/KVM 原始執行輸出（供除錯或檢視底層日誌）
./scripts/run_demo.sh part2 --verbose
```

#### Demo 展示實驗項目總覽

| 指令 | 對應模組（`src/`） | 預估耗時 | 實機展示之實驗項目與終端機表格內容 |
|---|---|---:|---|
| `./scripts/run_demo.sh part1` | 全部 6 大模組 + `results/evidence/` | `< 1s` | 呈現 6 大 eBPF 模組總覽，並並列比對 `do_filp_open` 編譯期前一條指令（Baseline `48 89 de` vs. Uno `0f 1f 44 00 08` 5B NOP）、活體 GDB 記憶體改寫（`int3 (0xcc)` vs. `call kprobe_nop_tramp`）、全核心 Trapless 率（`51.4% → 95.9%`）與微基準加速（`15.4×`）。 |
| `./scripts/run_demo.sh part2` | `core_bench/` | `~7s` | 於 Uno QEMU/KVM 同時啟動兩個隔離 Docker 容器（Container A：`10,000` 次、Container B：`50,000` 次 `openat()`），以表格對帳 Userspace 呼叫數、cgroup v2 eBPF Hits（`100% MATCH`、`Fail = 0`）、p50 延遲與 `do_filp_open+0xb0 [OPTIMIZED]` 狀態。 |
| `./scripts/run_demo.sh part2-opt` | `hook_spectrum/` | `~29s` | *（可選對比）*依序啟動 `baseline-clang16` 與 `uno` 核心，實測同一函式 `__x64_sys_pread64()` 內 5 種最佳化狀態（Jump-Opt、`<5B` BB 邊界、撞 `js`、`callq`、`0xf6` 雙陷阱）空 Handler 純探針開銷，直觀對比原版 `1/5 OPT` 延遲斷崖（約 `3.4×`）與 Uno `5/5 OPT` 全面壓平。 |
| `./scripts/run_demo.sh part3` | `midfunc_observe/` | `~10s` | **表 A**：於內聯函式 `open_last_lookups()`（`path_openat+0x250 [OPTIMIZED]`）同步分流三容器 RCU Fast-Path、`O_CREAT` REF-Walk 與 `-ENOENT` 並輸出核心內 `log2` 直方圖 p50（`0.00%` 掉包）；**表 B**：現場對比 `BPF_RB_NO_WAKEUP` 批次輪詢與預設即時喚醒（IPI 暴衝 `+22 µs`）之 `>25×` 喚醒調校成效。 |
| `./scripts/run_demo.sh part4` | `runtime_security/` + `pmu_diagnosis/` | `~15s` | **表 A & B**：部署 Mini-Tetragon 20 條中段規則（`20/20 [OPT]`）＋ `cgroup/connect4` 主動阻斷，對比 Benign（`0` 誤報、全放行）與 Attacker（捕獲 `/etc/shadow`、`/bench/secret_key`、`execve`、`commit_creds`、逃逸與 Port `9999` 主動 `BLOCKED (-EPERM)`）；**表 C**：即時讀取 5 種未掛探針 Syscall 之 Intel 硬體 vPMU（`Cycles`、`Insns`、`IPC`、`L1-I Miss`、`iTLB Miss`、`Branch Miss`）。 |
| `./scripts/run_demo.sh part5` | `uno_vuln_guard/` | `~36s` | **表 A**：活體觸發並緩解 4 項上游漏洞——（1）`strncpy_from_user+0xc1` SMAP `EFLAGS.AC=1` 100% Fail-Closed 中止；（2）`{do,undo}_nop_opt` TOCTOU 切換盲窗（雙層 `fentry` 100% 補抓漏報事件）；（3）載入 `1,047` 筆分支繞過黑名單並即時告警 `migrate_pages+0x10ab`（`1/1`）；（4）活體證實 `/sys/kernel/debug/kprobes/blacklist` 漏列 `kprobe_nop_tramp`。**表 B**：5 輪交錯 × 50,000 次 `openat()` 配對中位數防護開銷實測。 |

---

## 5. 實驗結果與關鍵發現（Experimental Results & Key Findings）

以下所有實驗數值均直接取自 `results/` 內之原始 CSV、JSON 摘要與執行日誌；USENIX ATC '24 論文實體機參考數據均獨立標註，不與本機 QEMU/KVM 實測值混用。

### RQ1：Linux 最佳化限制、Microbenchmark 與活體機制驗證

#### A. 全核心 `.text` 靜態最佳化缺口（`2,853,694` 條真實函式指令）

透過 `scripts/analyze_linux_opt_limits.py`，依據 `nm -S` 真實函式邊界、完整 `__ex_table`（1,176 筆）及 Linux `6.3.6` `can_boost()` / `can_optimize()` / `copy_optimized_instructions()` 精確判定（資料來源：[linux_opt_limits_summary.json](results/linux_opt_limits_summary.json)）：

| Kprobe 最佳化狀態 | Vanilla Linux（`baseline-clang16`） | Uno-kprobe（`uno`） | 失效根因與 Uno 改善機制 |
|---|---:|---:|---|
| **1. Jump-Optimized**（`0xe9`，0 trap） | `1,466,828`（**51.40%**） | `1,976,030`（**68.35%**） | 在 `jcc`/`call` 前插入可 Boost 的 5B NOP，連鎖解鎖 `+17.0%` 原生 Jump-Opt |
| **2. Boost-Only**（`#BP` + Boost，1 trap） | `571,886`（**20.04%**） | `100,095`（**3.46%**）（其中 `44,062` 被 NOP 救回） | `<5B` 視窗撞上不可 Boost 後續指令（`16.80% → 0.41%`）、跨基本塊跳躍目標（`2.08%`）、函式含間接跳躍（`0.58%`）或 `__ex_table`（`0.56%`） |
| **3. Non-Boostable**（`#BP` / `#BP+#DB`，1–2 traps） | `814,980`（**28.56%**） | `815,028`（其中 `751,641` 被救回，**92.2%**） | 改變 `%rip` 指令（`24.26%`）、Grp 2/3/4/5 ad-hoc 排除（`3.78%`）、CS/addr-size 前綴（`0.29%`）、特殊 Opcode（`0.19%`） |
| **總 Trapless（0 trap）覆蓋率** | **51.40%**（`48.60%` 仍陷 trap） | **95.87%**（僅 `4.13%` 殘留） | 完整吻合 USENIX ATC '24 Table 3（`96%`），並量化 `20.04%` Jump-Opt 連鎖缺口 |

#### B. 同函式 `__x64_sys_pread64()` 內 5 種狀態之實機延遲斷崖（110 輪全 `OK`）

於同一函式 `__x64_sys_pread64()` 內選定 5 個每次呼叫必經 1 次之中段掛點（資料來源：[linux_opt_tiers_rounds.csv](results/linux_opt_tiers_rounds.csv)、[linux_opt_tiers_summary.json](results/linux_opt_tiers_summary.json)）：

| 最佳化狀態（均位於 `__x64_sys_pread64()`） | 掛點（Base / Uno）與指令 | Base `[OPT]` | Uno `[OPT]` | Base 空 Handler Δp50 | Uno 空 Handler Δp50 | Base 容器 p50（OFF=`368 ns`） | Uno 容器 p50（OFF=`435 ns`） |
|---|---|---:|---:|---:|---:|---:|---:|
| **1. Jump-Opt**（0 trap `0xe9`） | `+0x1e` / `+0x1e`（5B `mov %rcx,0x8(%rsp)`） | Yes | Yes | **+101 ns**（1.0×） | +114 ns | 572 ns（`+204`） | 677 ns（`+242`） |
| **2a. Boost-Only（`<5B` 基本塊跳躍邊界）**（1 trap） | `+0x6c` / `+0x8f`（3B `mov %rax,%rbx`） | No | Yes | **+244 ns**（2.4×） | **+118 ns** | 650 ns（`+282`） | 668 ns（`+233`） |
| **2b. Boost-Only（`<5B` 緊接不可 Boost `js`）**（1 trap） | `+0x37` / `+0x37`（3B `test %rcx,%rcx`） | No | Yes | **+232 ns**（2.3×） | **+123 ns** | 650 ns（`+282`） | 679 ns（`+244`） |
| **3. Non-Boostable 可模擬（`callq`）**（1 trap） | `+0x67` / `+0x85`（5B `call vfs_read`） | No | Yes | **+283 ns**（2.8×） | **+121 ns** | 689 ns（`+321`） | **668 ns**（`+233`） |
| **4. No Optimization（Grp3 `0xf6`）**（2 traps） | `+0x54` / `+0x68`（5B `testb 0x7c(%r14)`） | No | Yes | **+437 ns**（4.3×） | **+116 ns** | 839 ns（`+471`） | **665 ns**（`+230`，**-20.7%**） |

![Linux Kprobe Boosting and Jump-Optimization Limitations](results/linux_opt_limitations_motivation.png)

#### C. Microbenchmark 重現、活體 GDB 記憶體證據與容器計數正確性

- **作者空 Handler Microbenchmark**（[microbench_summary.json](results/microbench_summary.json)、[microbench_baseline.log](results/microbench_baseline.log)、[microbench_uno.log](results/microbench_uno.log)）：QEMU/KVM 實測 Baseline（`kprobe_bench_test_func+0x33`，`int3`）中位數為 **`1,062 cycles`**（`1,062 / 1,122 / 1,027`），Uno（`+0x3d`，`[OPTIMIZED]`）中位數為 **`69 cycles`**（`69 / 69 / 70`），純機制加速達 **`15.4×`**（文獻 Table 4 實體機參考值：`6,235 vs. 612 cycles`，`10.2×`）。
- **活體 GDB 記憶體驗證**（[gdb_runtime_baseline.txt](results/evidence/gdb_runtime_baseline.txt)、[gdb_runtime_uno.txt](results/evidence/gdb_runtime_uno.txt)）：於 `do_filp_open()` 第一次 `call path_openat` 掛載同一支 eBPF 程式後，Baseline 於 `0xffffffff8138276a` 寫入 `cc`（`int3`）；Uno 則將 `0xffffffff814cbcfb`（`addr - 5`，原為 `0f 1f 44 00 08`）改寫為 `e8 10 90 bb ff`（`call kprobe_nop_tramp`），而原指令 `e8 fb 00 00 00`（`call path_openat`）完好無損。
- **全核心 NOP 覆蓋率掃描**（[kprobe_coverage_summary.json](results/kprobe_coverage_summary.json)）：涵蓋基本塊尾端解碼，Uno `.text` 共插入 **`838,082`** 個 5-byte NOP（兩顆 Baseline 均為 `0`），全核心 Trapless 覆蓋率自 **78.90% 提升至 98.03%**，全核心 `callq` 救回 **99.44%**，VFS `openat()` 相關函式 `callq` 救回 **100.0%（`122/122`）**。
- **容器 cgroup v2 計數正確性**（[container_counts.json](results/container_counts.json)）：雙核心同時執行容器 A（`10,000` 次）與容器 B（`50,000` 次）`openat()`，Userspace 成功數與核心 eBPF `bpf_hits` 皆 100% 精準一致（`10,000/10,000`、`50,000/50,000`，`fail = 0`，零跨容器汙染）。

![Microbenchmark Comparison](results/microbench_comparison.png)
![Compile-to-Runtime Mechanism Proof](results/compile_to_runtime_mechanism.png)

---

### RQ2：同編譯器靜態成本拆解與硬體 vPMU 微架構診斷

#### A. 三核心編譯器控制組與二進位膨脹分析

透過並排比較 `baseline`（Clang-18）、未修改官方 `baseline-clang16`（Clang-16.0.6、無 NOP）與 `uno`（修改版 Clang-16.0.5、含 5B NOP），徹底隔離編譯器版本差異與純 5-byte NOP 靜態開銷（資料來源：[kernel_size_summary.json](results/kernel_size_summary.json)、[clang16_rounds.csv](results/clang16_rounds.csv)、[mini_lebench_static.csv](results/mini_lebench_static.csv)）：

| 量測指標 | `baseline`（Clang-18） | `baseline-clang16`（控制組） | `uno`（5B NOP） | 歸因判讀 |
|---|---:|---:|---:|---|
| `vmlinux` `.text` 大小 | `26.64 MB` | `26.66 MB`（`+0.1%`） | **`31.06 MB`**（**`+16.6%`**） | `+4.42 MB` 全由 5B NOP 造成 |
| `path_openat()` / `do_filp_open()` | `3,301 B` / `308 B` | `3,393 B` / `318 B` | **`4,950 B`**（`+50.0%`） / **`415 B`**（`+34.7%`） | 熱路徑函式大幅膨脹 |
| 壓縮 `bzImage` 大小 | `11.57 MB` | `11.56 MB`（`-0.1%`） | **`12.21 MB`**（`+5.5%`） | 壓縮核心同步膨脹 |
| 未掛探針 `openat()` p50（10 輪） | `4,474.5 ns`（IQR `653.0`） | **`4,326.5 ns`**（IQR `261.8`） | **`5,101.5 ns`**（IQR `369.5`） | **`+775.0 ns`（`+17.9%`）** 純 5B NOP 靜態稅 |
| Mini-LEBench（7 種未掛探針 Syscall） | 與 Clang-16 重合 | `1.00×` 基準 | **`+10.4%` 至 `+23.3%`** | 平均 **`+18.1%`**（`getpid +10.4%`、`eventfd2 +14.0%`、`statx +16.0%`、`write +18.2%`、`read +21.7%`、`openat +23.3%`、`mmap_munmap +23.3%`） |

![Static Cost Tradeoff and Compiler Control](results/static_cost_tradeoff.png)

#### B. Intel Icelake 硬體 vPMU 微架構診斷（純 Ring-0）

利用 `src/pmu_diagnosis/` 以 `BPF_MAP_TYPE_PERF_EVENT_ARRAY` ＋ `bpf_perf_event_read_value()` 於 `raw_tp/sys_enter` 與 `sys_exit` 量測純 Ring-0 硬體計數器（`exclude_user=1, exclude_hv=1`，`enabled_mask=0x3f`，30 輪全 `OK`；資料來源：[pmu_static_diagnosis.csv](results/pmu_static_diagnosis.csv)、[secpmu_summary.json](results/secpmu_summary.json)）：

| 未掛探針 Syscall | 退休核心指令數（Base → Uno） | L1-Icache Misses（Base → Uno） | iTLB Misses（Base → Uno） | Branch Miss 變化 | 核心 IPC（Base → Uno） | 核心 Cycles 增幅 |
|---|---:|---:|---:|---:|---:|---:|
| `getpid` | `5,602 → 7,570`（**+35.1%**） | `765.5 → 937.2`（**+22.4%**） | `4.10 → 5.03`（**+22.6%**） | `+2.8%` | `0.73 → 0.90` | **+9.3%** |
| `read` | `7,823 → 10,205`（**+30.4%**） | `899.3 → 1,131.8`（**+25.8%**） | `5.51 → 7.71`（**+40.0%**） | `+5.1%` | `0.82 → 0.98` | **+11.2%** |
| `statx` | `25,480 → 32,231`（**+26.5%**） | `1,503.0 → 1,778.7`（**+18.3%**） | `19.14 → 19.22`（`+0.4%`） | `-8.8%` | `1.17 → 1.44` | `+1.4%` |
| `openat` | `50,287 → 63,956`（**+27.2%**） | `1,798.7 → 2,294.3`（**+27.6%**） | `28.82 → 30.24`（`+4.9%`） | `-1.3%` | `1.48 → 1.68` | **+13.7%** |
| `mmap+munmap` | `166,849 → 209,976`（**+25.8%**） | `2,354.0 → 3,424.9`（**+45.5%**） | `39.50 → 50.55`（**+28.0%**） | `-1.4%` | `1.97 → 2.14` | **+15.4%** |

**微架構歸因結論**：Branch Misses 幾乎不變（`-8.8%` 至 `+5.1%`），排除分支預測退化；Uno 跨 5 種 Syscall 穩定多退休 **`+25.8%–35.1%`** 條核心指令（如 `openat()` 每次多執行 `13,669` 條 5B NOP），且 `.text` 膨脹直接引發 **`+18.3%–45.5%`** 的 L1-Icache misses 與高達 **`+40.0%`** 的 iTLB misses。雖然 Intel Icelake 寬前端使核心 IPC 反而升高（`+9%–24%`），前端取指與 I-cache/iTLB 壓力仍轉化為 **`+9.3%–15.4%`** 淨核心 Cycles 開銷，完整對應 Mini-LEBench 的 `+18.1%` 端到端靜態成本。

![Hardware vPMU Static Cost Diagnosis](results/pmu_static_cost_diagnosis.png)

---

### RQ3：端到端容器擴展性與不可模擬指令反超交叉點

- **單掛點 `openat()` 端到端延遲（`do_filp_open` `callq`，40 輪交錯、200 萬筆樣本）**（[latency_summary.json](results/latency_summary.json)、[latency_rounds.csv](results/latency_rounds.csv)）：`A0` p50 `4,474.5 ns` → `A1` `4,948.5 ns`（`Δ = +474.0 ns`，p95 `+908.5 ns`）；`B0` `5,101.5 ns` → `B1` `5,444.5 ns`（`Δ = +343.0 ns`，p95 `+446.0 ns`）。雖然 Uno 追蹤增量方向上較低（p50 少 `131.0 ns`、p95 少 `462.5 ns`），但差距小於輪次間 KVM 變異（Mann-Whitney U `p = 0.94`）。
- **可模擬 `callq` 多探針擴展（`N = 0, 1, 3, 5`，60 輪）**（[multiprobe_summary.json](results/multiprobe_summary.json)、[multiprobe_rounds.csv](results/multiprobe_rounds.csv)）：因 `callq` 可由 x86 `int3_emulate_call()` 單次模擬而不觸發雙重陷阱，加上每掛點固定的 eBPF Handler 成本，三核心邊際斜率接近（`+308.6`、`+295.7`、`+347.4 ns/probe`，MWU `p = 0.3472`），5 掛點內不足以抵銷 Uno 的 `+775 ns` 靜態 NOP 稅。
- **多容器併發吞吐量（2 與 4 容器，36 輪）**（[throughput_rounds.csv](results/throughput_rounds.csv)）：在 4 容器併發下，開啟 eBPF 追蹤使 Baseline 吞吐量下降 `-9.7%`（`clang-18`）至 `-22.1%`（`clang-16`），而 Uno 僅下降 **`-2.8%`**（`181.9k → 176.8k ops/s`），顯示動態衝擊明顯較小，但總吞吐量仍受未掛探針靜態基準制約。
- **不可模擬雙次陷阱（`#BP + #DB`）多探針擴展與反超交叉點**（`0xc1`/`0xf6`/`0xf7` Grp2/Grp3 掛點，`baseline-clang16` vs. `uno`；[nonemul_scaling_rounds.csv](results/nonemul_scaling_rounds.csv)、[blindspot_summary.json](results/blindspot_summary.json)）：

| Syscall | 核心 | `N = 0` p50 | `N = 1` p50 | `N = 2` / `N = 3` p50 | `N = 5` p50 | 邊際斜率（`ns/probe`） | 絕對延遲反超交叉點 `N*` |
|---|---|---:|---:|---:|---:|---:|---|
| **`getpid()`** | `baseline-clang16`（2-trap） | `182 ns` | `633 ns` | `N=2`: `1,074 ns` | — | `+446 ns/probe` | **`N* ≈ 0.15`**（`N=1` 即快 `-28.1%`，`N=2` 快 **`-35.6%`**） |
| **`getpid()`** | `uno`（`[OPTIMIZED]`） | `213 ns` | **`455 ns`** | `N=2`: **`692 ns`** | — | **`+239 ns/probe`**（`1.86×`） | |
| **`read / pread64()`** | `baseline-clang16`（2-trap） | `371 ns` | `845 ns` | `N=3`: `1,737 ns` | `2,618 ns` | `+448 ns/probe` | **`N* ≈ 0.28`**（`N=1` 即快 `-20.9%`，`N=5` 快 **`-37.8%`**） |
| **`read / pread64()`** | `uno`（`[OPTIMIZED]`） | `429 ns` | **`668 ns`** | `N=3`: **`1,130 ns`** | **`1,629 ns`** | **`+239 ns/probe`**（`1.87×`） | |
| **`openat()`** | `baseline-clang16`（2-trap） | `3,803 ns` | `4,383 ns` | `N=3`: `5,273 ns` | `6,314 ns` | `+494 ns/probe` | **`N* ≈ 4.33`**（`N=5` 正式反超 **`-196 ns`**） |
| **`openat()`** | `uno`（`[OPTIMIZED]`） | `4,617 ns` | `4,810 ns` | `N=3`: `5,451 ns` | **`6,118 ns`** | **`+306 ns/probe`**（`1.61×`） | |

![Non-Emulatable Dual-Trap Scaling and Break-Even Crossover](results/nonemul_short_syscall_scaling.png)

---

### RQ4：完整 eBPF Hook 效能光譜與漸進式 Handler 歸因

#### A. 7 類 eBPF Hook 效能光譜（相同 cgroup v2 `PERCPU_HASH` 計數，Δp50 vs. OFF）

涵蓋 430 輪評測盲點實驗（全數 `OK`、200 萬筆 RingBuf 事件 `0` 掉包；資料來源：[hook_spectrum_rounds.csv](results/hook_spectrum_rounds.csv)）：

| Hook 類型 | 掛載位置與底層機制 | `read` Base Δp50 | `read` Uno Δp50 | `openat` Base Δp50 | `openat` Uno Δp50 |
|---|---|---:|---:|---:|---:|
| `raw_tp/sys_enter` | 靜態 Raw Tracepoint | — | — | `+83 ns` | `+292 ns` |
| `tp/syscalls/sys_enter_openat` | 靜態 Syscall Tracepoint | — | — | `+294 ns` | `+437 ns` |
| `fentry` | 函式入口（BTF Trampoline） | `+177 ns` | `+215 ns` | `+295 ns` | `+585 ns` |
| `kprobe+0x0` | 函式入口（`[FTRACE]`） | `+198 ns` | `+247 ns` | `+350 ns` | `+438 ns` |
| `kprobe.multi` | 函式入口（`CONFIG_FPROBE`） | `+165 ns` | `+240 ns` | `+320 ns` | `+482 ns` |
| `kprobe` 中段 `callq` | 函式中段（1-trap vs. NOP-opt） | `+312 ns` | **`+236 ns`** | `+285 ns` | `+328 ns` |
| `kprobe` 中段 `non-emul` | 函式中段（2-trap vs. NOP-opt） | **`+469 ns`** | **`+238 ns`** | **`+557 ns`** | **`+411 ns`** |

Baseline 一旦離開函式入口進入中段不可模擬點，開銷立即飆升 **`+2.4×`**（`+198 → +469 ns`）；**Uno-kprobe 則將函式中段任意指令壓平至 `+236–238 ns`**，與函式入口 `kprobe [FTRACE]`/`kprobe.multi` 幾乎無異、距 BTF `fentry`（`+215 ns`）僅 ~23 ns，卻換取全核心指令級中段觀測能力。

#### B. 漸進式 4 階 eBPF Handler 開銷歸因（`read()`，Δp50 vs. OFF）

依序堆疊四階 Handler 邏輯（資料來源：[handler_attribution_rounds.csv](results/handler_attribution_rounds.csv)）：

| Handler 階層 | Base 2-Trap | Base 1-Trap（`callq`） | Uno 2-Trap 位點 | Uno 1-Trap 位點 | 開銷歸因判讀 |
|---|---:|---:|---:|---:|---|
| **1. `empty`（`return 0;`）** | `+421 ns` | `+269 ns` | **`+119 ns`** | **`+117 ns`** | 純探針分派＋`bpf_prog_run`：Uno 較 2-trap 快 **`3.5×`**、較 1-trap 快 **`2.3×`** |
| **2. `array`（`PERCPU_ARRAY++`）** | `+423 ns`（`+2`） | `+276 ns`（`+7`） | `+120 ns`（`+1`） | `+118 ns`（`+1`） | Per-CPU 陣列遞增幾乎零開銷（`+1–7 ns`） |
| **3. `cgroup_hash`** | `+463 ns`（`+40`） | `+303 ns`（`+27`） | `+235 ns`（`+115`） | `+231 ns`（`+113`） | `bpf_get_current_cgroup_id()` ＋ `PERCPU_HASH` 查找成本 |
| **4. `ringbuf`（128 B 事件）** | `+579 ns`（`+116`） | `+399 ns`（`+96`） | `+467 ns`（`+232`） | `+469 ns`（`+238`） | 高頻 `read()` 使 Consumer 保持甦醒；較稀疏的 `openat()`（間隔 ~5 µs）若採預設 `flag=0` 會觸發跨 vCPU `epoll_wait` IPI 喚醒，暴增至 **`+22.8–27.4 µs`** |

![eBPF Hook Spectrum](results/ebpf_hook_spectrum.png)
![Progressive eBPF Handler Attribution](results/ebpf_handler_attribution.png)

---

### RQ5：函式中段 VFS 深度觀測、RingBuf 調校與 Mini-Tetragon 安全代理

#### A. 內聯函式 VFS 中段路徑分流與 RingBuf 工程調校（`src/midfunc_observe/`）

於 `do_filp_open`（`call path_openat` 中段直接解析 `struct filename *` 與 `struct open_flags *`）結合 **`path_openat+0x250 [OPTIMIZED]`**——該掛點位於 **已被編譯器內聯進 `path_openat()` 的 `open_last_lookups()`** 內（`fentry` 完全無法掛載），並搭配 `kretprobe/do_filp_open` 寫入核心內 24-bucket `log2` 延遲直方圖（`18,000/18,000` 事件 `0` 掉包；資料來源：[midfunc_branch_demo_uno.json](results/evidence/midfunc_branch_demo_uno.json)、[midfunc_summary.json](results/midfunc_summary.json)）：

| 容器（cgroup v2） | 中段解析檔名與 Flags | 總開啟數 | RCU Fast-Path | Mid-Walk REF-Walk | 錯誤返回（`err`） | 核心內 `log2` 直方圖 p50 |
|---|---|---:|---:|---:|---:|---|
| **Container A（`rcu_fast`）** | `/bench/fast_target`（`O_RDONLY`） | `10,000` | **`10,000`（100%）** | `0` | `0` | **`3,187 ns`**（89.9% 落於 `[2, 4) µs`） |
| **Container B（`ref_fallback`）** | `/bench/create_ref`（`O_CREAT\|O_RDWR`） | `5,000` | `0` | **`5,000`（100%）** | `0` | **`12,575 ns`**（93.5% 落於 `[8, 16) µs`，慢 4×） |
| **Container C（`err_enoent`）** | `/bench/missing_secret`（`O_RDONLY`） | `3,000` | `3,000`（負 dentry） | `0` | **`3,000`（`-ENOENT`）** | **`6,588 ns`**（82.2% 落於 `[4, 8) µs`） |

- **RingBuf 調校實證**（[midfunc_obs_rounds.csv](results/midfunc_obs_rounds.csv)、[ringbuf_drop_sweep.csv](results/ringbuf_drop_sweep.csv)）：完整中段 VFS 分支觀測＋核心內直方圖（`midfunc_hist`，`+709 / +737 ns`）與入口 `fentry+fexit`（`+840 / +717 ns`）幾乎同價；將 Mini-Opensnoop RingBuf 由預設喚醒（`+23.6–23.7 µs`）改為 **`BPF_RB_NO_WAKEUP`** 搭配 1 ms 批次輪詢後，延遲大幅壓低 **`>25×`** 至 **`+822–954 ns`**（`0` 掉包）。高頻雙容器緩衝區掃描（`16 KB`–`4 MB`）顯示 `16 KB` 掉包 `86.9%–89.7%`、`64 KB` 掉包 `49.3%–59.1%`，而 **`≥256 KB`** 起即可於 **`177k–227k events/s`** 達成 **`0.0%` 掉包**。

![Mid-Function VFS Observability](results/midfunc_vfs_observability.png)
![In-Kernel Histogram and RingBuf Sweep](results/midfunc_hist_and_ringbuf.png)

#### B. Mini-Tetragon 20 規則容器安全代理與主動阻斷（`src/runtime_security/`）

橫跨 5 大安全域（`FILE_OPEN`、`FILE_IO`、`EXECVE`、`PRIVILEGE`、`ESCAPE`）部署 20 條函式中段規則（`uno` 全部 `20/20 [OPTIMIZED]`、`baseline-clang16` 為 `0/20`），並結合 `cgroup/connect4` 與 `cgroup_skb/egress` 實作主動網路封鎖（資料來源：[sec_demo_uno.json](results/evidence/sec_demo_uno.json)、[runtime_sec_scaling.csv](results/runtime_sec_scaling.csv)）：

- **攻防與主動阻斷驗證**：Benign 容器（500 次正常 `openat+pread` 觸發 `5,504` 次規則比對）全程 **`0` 誤報** 且 UDP `:8888`/`:9999` 正常放行；Attacker 容器精準回收 **`6/6` 安全告警（`0` 掉包）**（`SENSITIVE_FILE_OPEN × 2`、`PROCESS_EXECVE`、`CRED_COMMIT_PRIV`、`CONTAINER_ESCAPE`、`CGROUP_CONNECT4_BLOCK`），對 `:9999` 之連線被 `cgroup/connect4` 主動以 **`-EPERM`** 阻斷（`0` 封包外洩）。
- **多規則擴展效能（80 輪全 `OK`）**：

| 良性工作負載 | 核心 | `0` 規則 | `6` 規則 | `12` 規則 | `20` 規則（全開） | 全開 20 規則對比 |
|---|---|---:|---:|---:|---:|---|
| **`read()`** | `baseline-clang16` | `369 ns` | `364 ns` | `2,636 ns` | `2,647 ns` | Uno 快 **`-978 ns`（`-36.9%`）** |
| **`read()`** | `uno`（`20/20 [OPT]`） | `437 ns` | `428 ns` | **`1,690 ns`** | **`1,669 ns`** | |
| **`openat()`** | `baseline-clang16` | `3,866 ns` | `6,640 ns` | `6,609 ns` | `6,632 ns` | Uno 於 6/12/20 規則 **全面領先絕對延遲**（`-54` 至 `-365 ns`） |
| **`openat()`** | `uno`（`20/20 [OPT]`） | `4,476 ns` | **`6,511 ns`** | **`6,244 ns`** | **`6,578 ns`** | |

![Mini-Tetragon 20-Rule Container Security Scaling](results/runtime_security_tetragon.png)

---

### RQ6：Uno-kprobe 原始碼漏洞審計與 eBPF 縱深防禦緩解

直接審計 `atc24-uno-kprobe/linux/arch/x86/kernel/kprobes/nop-opt/{nop-opt.c,nop-opt_64.S}` 後，本專案揭露四項真實安全與穩定性缺陷，並於 QEMU/KVM 以 `src/uno_vuln_guard/` 實證檢測與緩解效果（資料來源：[uno_vuln_static_audit.json](results/uno_vuln_static_audit.json)、[uno_vuln_guard_summary.json](results/uno_vuln_guard_summary.json)、[uno_vuln_toctou_trials.csv](results/uno_vuln_toctou_trials.csv)、[uno_vuln_guard_overhead_rounds.csv](results/uno_vuln_guard_overhead_rounds.csv)）：

| 漏洞／缺陷與上游程式碼位置 | 實機重現與量化證據 | `uno_vuln_guard` eBPF 緩解方案 | 實測成效與開銷 |
|---|---|---|---|
| **1. `do_nop_opt` / `undo_nop_opt` TOCTOU 切換盲窗**（`nop-opt.c#L69-L85` 先移除 `int3` 經 `text_poke_sync()` 後才寫入 `call`） | 實測切換空窗：`do_nop_opt()` 平均 **`55.1 µs`**（最高 `61.1 µs`）、`undo_nop_opt()` 平均 **`62.4 µs`**（最高 **`120.5 µs`**）；3 次併發 `250k openat()` 試驗中，單層 Uno 於空窗內漏接 **`27/27`（100%）** 呼叫 | 雙層縱深防禦：以 `fentry/fexit` 監控 `{do,undo}_nop_opt` 切換狀態，由常駐 `fentry/do_filp_open` 於盲窗內自動接手補抓 | 雙層 `fentry` 補抓 **`27/27`（100.0%）**、`0` 漏報；全套防護僅增 **`+72 ns`（`+1.5%`）**（`4,798 → 4,870 ns`，5 輪 × 50k 次） |
| **2. `kprobe_nop_tramp` 缺少 `CLAC`（SMAP 關閉風險）**（`nop-opt_64.S#L17-L69` 未如 `opt.c` 執行 `CLAC`） | 掛於 `strncpy_from_user+0xc1 [OPTIMIZED]`（`STAC..CLAC` 區間），實測 **`10,073/10,073`（100.0%）** 進入時 `EFLAGS.AC=1`（`0x40246`），且因無 `#BP` 與 `CLAC`，Handler 實際於 SMAP 關閉狀態執行 | Handler 入口檢查 `ctx->eflags & (1ULL << 18)`，偵測到 `AC == 1` 即發送 `SMAP_EFLAGS_AC1` RingBuf 告警並 **Fail-Closed 提前 `return 0;`** | **`10,073/10,073`（100.0%）** 即時偵測並安全中止，`0` 掉包 |
| **3. `can_nop_opt()` 漏檢直接分支繞過**（`nop-opt.c#L21-L45` 僅驗證 `addr - 5` 為 5B NOP） | 靜態掃描 `build/uno/vmlinux` 共 `838,023` 個 5B NOP 位點，發現 **`1,047`** 個（含 119 個不可 Boost）存在函式內分支直跳 `addr` 而跳過 `addr - 5` 的繞過掛點 | 將全數 `1,047` 筆位址載入 `bypass_blacklist` BPF HashMap，由 `fentry/arch_prepare_nop_opt_kprobe` 即時比對並檢查 `[addr-5, addr-1]` 重疊 | 實測不可 Boost 繞過點 `migrate_pages+0x10ab`（`0xffffffff8148c8db`）即時告警 **`1/1`（100%）**（`BRANCH_BYPASS_SITE`；[vuln_bypass_guard_uno.json](results/evidence/vuln_bypass_guard_uno.json)） |
| **4. `kprobe_nop_tramp` 漏列黑名單與 `kp` 缺 NULL 檢查**（`nop-opt_64.S` 缺 `_ASM_NOKPROBE`、`nop-opt.c#L93`） | 活體 `/sys/kernel/debug/kprobes/blacklist`（[uno_kprobe_blacklist_proof.txt](results/evidence/uno_kprobe_blacklist_proof.txt)）僅列 `kprobe_nop_callback`（`0xffffffff81084c20`），漏列 `kprobe_nop_tramp`（`0xffffffff81084d10`） | `fentry/register_kprobe` 即時監控 `[tramp_start, tramp_end]` 範圍（於啟用 `CONFIG_BPF_LSM=y` 時可進一步回傳 `-EPERM` 阻斷） | 即時偵測就緒；徹底根治仍需上游核心 Patch（改為先寫 `call` 後去 `int3`、補上 `CLAC`、`_ASM_NOKPROBE` 與 `if (!kp)`） |

![Uno-kprobe Vulnerability Mitigation](results/uno_vuln_guard_mitigation.png)

---

### 實務追蹤機制選型矩陣

| 應用與部署情境 | 推薦追蹤機制 | 關鍵實測依據 |
|---|---|---|
| **僅需函式入口或系統呼叫邊界計數／參數擷取** | `raw_tp` / `fentry` / `kprobe.multi` | 無靜態 NOP 稅，`read()` 上增量僅 `+165–198 ns`（RQ4） |
| **偶發／低佔空比函式中段除錯（平時未掛探針）** | 原版 Linux Kprobe（`int3` / `optprobe`） | 避免系統承受 `+16.6%` `.text` 膨脹與平均 `+18.1%` 未掛探針靜態成本（RQ2） |
| **常駐高密度中段安全代理、內聯函式觀測、或短 Syscall 不可模擬指令熱路徑** | **Uno-kprobe（`CONFIG_KPROBES_NOP_OPT`）** | 全核心 Trapless 覆蓋率 `95.87%–98.03%`；`getpid`/`read` 於 `N=1` 即反超（`-20.9%` 至 `-37.8%`）；Mini-Tetragon 20 規則下 `read` 快 `-36.9%` 且 `openat` 全面領先；中段速度距 `fentry` 僅 ~23 ns（RQ1、RQ3–RQ5） |
| **高頻 eBPF 事件串流（Opensnoop / 安全稽核）** | `BPF_MAP_TYPE_RINGBUF` ＋ **`BPF_RB_NO_WAKEUP`**（`≥256 KB`） | 消除跨 vCPU `epoll_wait` IPI 暴衝（`+23.6 µs → +822–954 ns`，降逾 `25×`），並於 `177k–227k ev/s` 達成 `0.0%` 掉包（RQ5） |

---

## 6. 完整 19 張實驗圖表索引（Artifact Figure Index）

以下 19 張圖表皆位於 `results/`，並直接由對應之原始資料集與管線腳本產出：

| 編號 | 圖表檔案 | 對應主題與核心指標 | 對應原始資料與證據 |
|---:|---|---|---|
| 1 | [microbench_comparison.png](results/microbench_comparison.png) | 空 Handler Microbenchmark（`1,062 vs. 69 cycles`，`15.4×`）vs. 論文 Table 4 參考值 | [microbench_summary.json](results/microbench_summary.json)、[microbench_baseline.log](results/microbench_baseline.log)、[microbench_uno.log](results/microbench_uno.log) |
| 2 | [compile_to_runtime_mechanism.png](results/compile_to_runtime_mechanism.png) | 編譯期 `X86KprobeOpt` 到執行期活體 GDB 記憶體證明（`0xcc` vs. `e8 ...`） | [gdb_runtime_baseline.txt](results/evidence/gdb_runtime_baseline.txt)、[gdb_runtime_uno.txt](results/evidence/gdb_runtime_uno.txt) |
| 3 | [kprobe_coverage.png](results/kprobe_coverage.png) | 全核心 `.text` Trapless 覆蓋率（`78.9% → 98.0%`）與 `838k` 5B NOP 數量 | [kprobe_coverage_summary.json](results/kprobe_coverage_summary.json) |
| 4 | [container_counts.png](results/container_counts.png) | 容器 A（`10k`）與 B（`50k`）cgroup v2 計數正確性（`fail = 0`） | [container_counts.json](results/container_counts.json) |
| 5 | [syscall_latency.png](results/syscall_latency.png) | 單掛點 `openat()` p50/p95 總覽（`A0/A1/B0/B1`，10 輪交錯） | [latency_rounds.csv](results/latency_rounds.csv)、[latency_summary.json](results/latency_summary.json) |
| 6 | [latency_distribution_and_rounds.png](results/latency_distribution_and_rounds.png) | 200 萬筆樣本 eCDF 與逐輪配對檢定（Mann-Whitney U `p = 0.94`） | [latency_rounds.csv](results/latency_rounds.csv)、`results/raw/` |
| 7 | [static_cost_tradeoff.png](results/static_cost_tradeoff.png) | 三核心編譯器控制組（`clang-18` / `clang-16` / `uno`）體積膨脹與 `+775 ns` 靜態稅 | [kernel_size_summary.json](results/kernel_size_summary.json)、[clang16_rounds.csv](results/clang16_rounds.csv) |
| 8 | [multiprobe_scaling.png](results/multiprobe_scaling.png) | 可模擬 `callq` 多探針擴展曲線（`N = 0, 1, 3, 5`，60 輪） | [multiprobe_rounds.csv](results/multiprobe_rounds.csv)、[multiprobe_summary.json](results/multiprobe_summary.json) |
| 9 | [multicontainer_throughput.png](results/multicontainer_throughput.png) | 2 與 4 容器併發聚合 `openat()` 吞吐量（36 輪） | [throughput_rounds.csv](results/throughput_rounds.csv) |
| 10 | [mini_lebench_static.png](results/mini_lebench_static.png) | 跨 7 種 Syscall 未掛探針靜態 NOP 開銷（`+10.4%` 至 `+23.3%`，平均 `+18.1%`） | [mini_lebench_static.csv](results/mini_lebench_static.csv) |
| 11 | [nonemul_short_syscall_scaling.png](results/nonemul_short_syscall_scaling.png) | 不可模擬雙次陷阱擴展（`getpid`、`read`、`openat`）與反超交叉點 `N*` | [nonemul_scaling_rounds.csv](results/nonemul_scaling_rounds.csv)、[blindspot_summary.json](results/blindspot_summary.json) |
| 12 | [ebpf_hook_spectrum.png](results/ebpf_hook_spectrum.png) | 7 類 eBPF Hook 效能光譜（`raw_tp` 至函式中段 `non-emul`） | [hook_spectrum_rounds.csv](results/hook_spectrum_rounds.csv)、[blindspot_summary.json](results/blindspot_summary.json) |
| 13 | [ebpf_handler_attribution.png](results/ebpf_handler_attribution.png) | 漸進式 4 階 Handler 開銷拆解（`empty` → `array` → `cgroup_hash` → `ringbuf`） | [handler_attribution_rounds.csv](results/handler_attribution_rounds.csv)、[blindspot_pipeline.log](results/blindspot_pipeline.log) |
| 14 | [midfunc_vfs_observability.png](results/midfunc_vfs_observability.png) | 三容器內聯 `open_last_lookups()` VFS 路徑分流與核心內 `log2` 直方圖 | [midfunc_branch_demo_uno.json](results/evidence/midfunc_branch_demo_uno.json)、[midfunc_summary.json](results/midfunc_summary.json) |
| 15 | [midfunc_hist_and_ringbuf.png](results/midfunc_hist_and_ringbuf.png) | `BPF_RB_NO_WAKEUP`（降逾 25×）與 RingBuf 緩衝區掉包壓力掃描（`16 KB`–`4 MB`） | [midfunc_obs_rounds.csv](results/midfunc_obs_rounds.csv)、[ringbuf_drop_sweep.csv](results/ringbuf_drop_sweep.csv) |
| 16 | [runtime_security_tetragon.png](results/runtime_security_tetragon.png) | Mini-Tetragon 20 規則擴展（`read` 快 `-36.9%`）與 `cgroup/connect4` 主動阻斷 | [runtime_sec_scaling.csv](results/runtime_sec_scaling.csv)、[sec_demo_uno.json](results/evidence/sec_demo_uno.json) |
| 17 | [pmu_static_cost_diagnosis.png](results/pmu_static_cost_diagnosis.png) | 純 Ring-0 Intel Icelake vPMU 微架構診斷（退休指令、L1-Icache/iTLB Misses、IPC、Cycles） | [pmu_static_diagnosis.csv](results/pmu_static_diagnosis.csv)、[secpmu_summary.json](results/secpmu_summary.json) |
| 18 | [linux_opt_limitations_motivation.png](results/linux_opt_limitations_motivation.png) | 全核心 Boosting/Jump-Opt 缺口（`48.6%` 陷 trap）與 `__x64_sys_pread64()` 5 階斷崖 | [linux_opt_limits_summary.json](results/linux_opt_limits_summary.json)、[linux_opt_tiers_rounds.csv](results/linux_opt_tiers_rounds.csv) |
| 19 | [uno_vuln_guard_mitigation.png](results/uno_vuln_guard_mitigation.png) | TOCTOU `27/27` 補抓、SMAP `10,073` Fail-Closed、`1,047` 繞過守衛與 `+1.5%` 開銷 | [uno_vuln_guard_summary.json](results/uno_vuln_guard_summary.json)、[uno_vuln_toctou_trials.csv](results/uno_vuln_toctou_trials.csv)、[uno_vuln_guard_overhead_rounds.csv](results/uno_vuln_guard_overhead_rounds.csv) |

---

## 7. 研究限制與效度威脅（Limitations & Threats to Validity）

1. **虛擬化筆電環境之輪次變異**：所有實測皆於 WSL2 + QEMU/KVM 筆電上執行。對於執行時間較長的單點 `openat()`（約 `4.5 µs`），排程與溫控造成之輪次間變異（`IQR 473–2,030 ns`）大於單次可模擬 `callq` 掛點差距（約 `131 ns`）。因此本研究在單點 `openat()` 誠實報告未達統計顯著，並透過高信噪比極短 Syscall（`getpid`、`read`）、不可模擬雙次陷阱指令與多規則安全代理建立統計穩健結論。
2. **上游核心設定未啟用 `CONFIG_BPF_LSM`**：為與上游 `atc24-uno-kprobe` 原始 `kernel.config` 保持一致，三顆核心未開啟 `CONFIG_BPF_LSM`。第 5 節（RQ5）之容器主動阻斷係以已啟用之 `CONFIG_CGROUP_BPF`（`cgroup/connect4` 回傳 `0` → `-EPERM`）實作；若於啟用 `CONFIG_BPF_LSM=y` 的核心上，同一份 `sec_policies` cgroup Map 可無縫擴展至 `SEC("lsm/file_open")` 實作檔案層主動攔截。
3. **QEMU/KVM 與實體機絕對數值差異**：虛擬化環境下之例外處理與 VM-Exit 延遲特性異於實體機（例如空 Handler Microbenchmark 本機實測 `1,062 vs. 69 cycles`，而論文 Table 4 實體機為 `6,235 vs. 612 cycles`；Mini-LEBench 靜態稅本機為 `+18.1%`，實體機約 `+10%`）。本研究所有推論皆嚴格建立於同一套三核心 QEMU/KVM 控制矩陣內的相對比較，不跨環境混算。
4. **eBPF 漏洞緩解之邊界**：`src/uno_vuln_guard/` 在不重編核心前提下，以 `+1.5%` 開銷徹底消除 TOCTOU 切換盲窗漏報（`27/27`）、即時攔止 SMAP `AC=1` 執行（`10,073/10,073`）並針對 `1,047` 個分支繞過點發出告警；惟欲從根源阻斷惡意掛載與避免核心層 NULL 解參考，仍須套用上游核心 Patch（調整為先寫入 `call` 再移除 `int3`、補上 `CLAC`、`_ASM_NOKPROBE(kprobe_nop_tramp)` 及 `kprobe_nop_callback()` 之 `if (!kp)` 防呆檢查）。

---

## 8. 參考文獻與引用格式（References & Citation）

### 上游論文（USENIX ATC '24）

```bibtex
@inproceedings{jia2024unokprobe,
  author    = {Jinghao Jia and Michael V. Le and Salman Ahmed and Dan Williams and Hani Jamjoom and Tianyin Xu},
  title     = {Fast (Trapless) Kernel Probes Everywhere},
  booktitle = {2024 USENIX Annual Technical Conference (USENIX ATC 24)},
  year      = {2024},
  pages     = {379--386},
  address   = {Santa Clara, CA},
  publisher = {USENIX Association},
  url       = {https://www.usenix.org/conference/atc24/presentation/jia}
}
```

### 本實證研究 Artifact

```bibtex
@misc{virtualizationfp2024unokprobe,
  title        = {Evaluating Trapless Kernel Probes (Uno-kprobe) for Containerized eBPF Observability, Runtime Security, and Vulnerability Mitigation},
  howpublished = {\url{https://github.com/Hwchia1103/VirtualizationFP}},
  note         = {Artifact repository built on Linux 6.3.6, LLVM/Clang 16, and QEMU/KVM}
}
```

---

## 9. AI 工具使用聲明（AI Usage Disclosure）

本專案於研究實作與工程自動化過程中，秉持透明與可重現原則，將大型語言模型／AI 編碼代理（Coding Agent）作為開發協作工具使用，具體分工與驗證界線如下：

1. **AI 輔助之開發與分析環節**：
   - **建置與實驗管線自動化**：協助撰寫低記憶體 `Release` 版建置腳本（`Dockerfile.uno-build`）、QEMU/KVM 多核心實驗編排腳本（`scripts/run_*_{guest,pipeline}.sh`）、vmlinux 反組譯靜態分析工具（`analyze_*.py`、`find_*_sites.py`）、19 張視覺化繪圖腳本（`plot*.py`），以及終端機表格化互動 Demo 腳本（`run_demo.sh`、`run_demo_guest.sh`、`demo_table.py`）。
   - **eBPF 與 Userspace 程式碼協作**：協助草擬、除錯與重構 `src/` 下 6 大 eBPF 模組（包含 CO-RE／指標偏移讀取、eBPF Verifier 邊界檢查修補、`BPF_RB_NO_WAKEUP` 環形緩衝區調校與 `PERF_EVENT_ARRAY` vPMU 讀取）。
   - **程式碼審計與文件潤飾**：輔助檢視上游 `atc24-uno-kprobe` 之 `nop-opt.c` / `nop-opt_64.S` 實作潛在缺陷，並協助整理 `README.md`、實驗報告與 Demo 簡報講稿之排版結構。
2. **人工主導設計與實機實證保證**：
   - **零捏造數據**：本專案所有實驗數據（涵蓋逾 1,000 輪 QEMU/KVM 容器壓測、活體 GDB 記憶體轉儲、Intel Icelake 硬體 vPMU 計數器讀值、Mini-Tetragon 攻防阻斷紀錄與 4 項 Uno-kprobe 漏洞實機重現證據）皆由本機實際編譯三顆核心並執行取得，完整原始日誌、CSV 與 JSON 均留存於 `results/` 供獨立核驗，未包含任何由 AI 臆測或生成之模擬數值。
   - **完整檢驗責任**：所有研究問題（RQ1–RQ6）之實驗設計、三核心編譯器控制組設定、對照組隔離邏輯、異常數值排查與最終程式碼／結論之正確性，均由專案作者親自審查並負完全責任。
