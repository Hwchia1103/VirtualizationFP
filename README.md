# 以 eBPF 比較 Kprobe 與 Uno-kprobe 容器系統呼叫追蹤成本

本專案在 x86-64 QEMU/KVM 環境下，對原版 Linux Kprobe 與 USENIX ATC '24 Uno-kprobe（`CONFIG_KPROBES_NOP_OPT`）進行完整實作、機制驗證與端到端容器追蹤成本量測。

- 實驗規格與選定依據：[spec.md](spec.md)
- 完整環境、掛點證據、數據結論與 18 張圖表指標解析：[results/environment_and_conclusion.md](results/environment_and_conclusion.md)
- eBPF 5 大功能模組原始碼總覽：[src/README.md](src/README.md)
- 現場 Demo 流程（含 18 張圖表串講與 Q&A）：[DEMO.md](DEMO.md)
- 建置與執行歷程紀錄：[PROGRESS.md](PROGRESS.md)

## 實測結果一覽（全部來自本機實際執行輸出）

1. **階段 1 — 作者 microbenchmark（QEMU/KVM，`-smp 2 -m 2048 -cpu host`）**：
   - Baseline（`kprobe_bench_test_func+0x33`，`int3`）：`1,062 / 1,122 / 1,027`（中位數 **1,062 cycles**）
   - Uno（`kprobe_bench_test_func+0x3d`，`[OPTIMIZED]`）：`69 / 69 / 70`（中位數 **69 cycles**，**15.4×**）
   - *文獻參考（不混用）*：論文 Table 4 實體機結果為 `6,235` vs. `612 cycles`（10.2×）。
2. **階段 2 — `openat()` 掛點與活體路徑驗證**：
   - Baseline：`do_filp_open+0x9a`（`0xffffffff8138276a`），活體 GDB 確認為 `0xcc (int3)`，普通行程 5,000 次 `openat()` → `bpf_hits = 5000`。
   - Uno：`do_filp_open+0xb0`（`0xffffffff814cbd00`），前置 5-byte NOP `0f 1f 44 00 08` 於執行期改寫為 `e8 10 90 bb ff`（`call 0xffffffff81084d10 <kprobe_nop_tramp>`），原 `call path_openat` 完整保留，普通行程 5,000 次 `openat()` → `bpf_hits = 5000`。
3. **階段 3 — 容器 A / B 計數正確性（Guest 內 Docker + cgroup v2）**：
   - Baseline 與 Uno 兩顆核心皆為：容器 A `10,000 / 10,000 / 0 / 10,000`、容器 B `50,000 / 50,000 / 0 / 50,000`（呼叫 / 成功 / 失敗 / BPF hit）。
4. **階段 4 — 端到端容器 syscall 延遲（A0/A1/B0/B1，各 10 輪交錯 × 50,000 次，固定 CPU 1）**：
   - `A0`：p50 **4,474.5 ns**（IQR 653.0）、p95 **7,408.5 ns**（IQR 1,374.8）
   - `A1`：p50 **4,948.5 ns**（IQR 400.8）、p95 **8,317.0 ns**（IQR 1,493.8）→ 增量 `A1 − A0` = **+474.0 ns**（p50）/ **+908.5 ns**（p95）
   - `B0`：p50 **5,101.5 ns**（IQR 369.5）、p95 **8,549.0 ns**（IQR 663.0）
   - `B1`：p50 **5,444.5 ns**（IQR 294.5）、p95 **8,995.0 ns**（IQR 1,079.8）→ 增量 `B1 − B0` = **+343.0 ns**（p50）/ **+446.0 ns**（p95）
   - 兩者追蹤增量差（p50 `131.0 ns`、p95 `462.5 ns`）方向上顯示 Uno 追蹤增量較低，但小於輪次間變異（Mann-Whitney U `p = 0.94`）。
5. **延伸實驗 1 — 同編譯器控制組（`baseline-clang16`，未修改官方 `clang-16.0.6`）**：
   - `vmlinux` text：`clang-18` `26.64 MB` vs `clang-16` `26.66 MB`（`+0.1%`）vs `Uno` `31.06 MB`（**`+16.6%`**；`path_openat()` `+50.0%`、`do_filp_open()` `+34.7%`）。
   - 未掛探針 `openat()` p50：`C0 (clang-16)` **4,326.5 ns**（較 `A0` 快 `-148 ns`），證實 Uno 多出的 **+775 ns（+17.9%）** 100% 來自 5-byte NOP 靜態成本而非編譯器版本差異。
6. **延伸實驗 2 — 全核心 Trapless 覆蓋率掃描（論文 Table 1 & Table 3 實測）**：
   - Uno `.text` 實際插入 **838,082 個** `0f 1f 44 00 08`（兩顆 Baseline 皆為 `0`），全核心可 trapless 覆蓋率由 **78.9% → 98.0%**；全核心 `callq` 救回 **99.4%**，VFS `openat()` 函式 `callq` 救回 **100.0%**（`122/122`）。
7. **延伸實驗 3 — 多探針 eBPF 擴展實驗（`N = 0, 1, 3, 5` 個不可 boost `callq` 掛點，共 60 輪）**：
   - 60 輪全數 `OK`、`bpf_hits = N × 50,000` 100% 精準；Baseline 皆 `opt=0/N`，Uno 皆 `opt=N/N`。
   - `N = 1, 3` 時 Uno 邊際開銷（`+359 / +816 ns`）低於 Baseline（`+364–533 / +1,043–1,076 ns`）；`N = 5` 時三核心邊際斜率接近（`296–347 ns/probe`，MWU `p = 0.35`），顯示在單次模擬 trap（`callq`）與真實 eBPF handler 成本下，5 掛點內尚不足以抵銷 Uno 的 `+775 ns` 靜態 NOP 成本。
8. **延伸實驗 4 — 多容器併發吞吐量（2 與 4 容器，共 36 輪）**：
   - 36 輪全數 `OK` 且各容器獨立 cgroup v2 `bpf_hits` 100% 精準；4 容器開啟 eBPF 追蹤後 Baseline 吞吐量降 `-9.7%` 至 `-22.1%`，Uno 僅降 **`-2.8%`**（動態衝擊較小，但靜態基準較低）。
9. **延伸實驗 5 — Mini-LEBench 跨 7 種 Syscall 未掛探針靜態開銷**：
   - 涵蓋 `getpid`、`eventfd2`、`read`、`write`、`statx`、`openat`、`mmap_munmap`；`clang-18` 與 `clang-16` 幾乎重疊，Uno 跨 7 項 syscall 一致增加 **+10.4% 至 +23.3%**（平均 **+18.1%**）。
10. **評測盲點補齊（430 輪全 `OK`，`baseline-clang16` vs. `uno`）**：
    - **極短 Syscall ＋ 不可模擬（雙次 `#BP+#DB`）多探針反超**：Uno 每掛點邊際開銷穩定較 Baseline 低 ~200 ns（`1.61–1.87×`），`getpid`（`-28.1%` / `-35.6%`）與 `read`（`-20.9%` / `-37.8%`）於 `N=1` 即絕對反超，`openat` 於 `N* ≈ 4.33`（`N=5`）交叉反超。
    - **完整 7 類 eBPF Hook 效能光譜**：在 `read` 上 Baseline 中段不可模擬點驟升至 `+469 ns`（+2.4×），Uno 中段（`+236–238 ns`）與入口 `kprobe [FTRACE]`/`kprobe.multi` 幾乎無異、距 `fentry`（`+215 ns`）僅 ~23 ns。
    - **漸進式 4 階 Handler 開銷歸因**：純 `empty`（`return 0;`）顯示 Uno 僅 `+117–119 ns`（較雙次 trap `+421 ns` 快 **3.5×**、單次 `callq` `+269 ns` 快 **2.3×**）；`PERCPU_ARRAY++` 僅增 `+1–7 ns`。
11. **函式中段 VFS 深度觀測、核心內直方圖與 Mini-Opensnoop RingBuf（80 輪全 `OK`）**：
    - 透過掛載於內聯 `open_last_lookups()` 內的 `path_openat+0x250 [OPTIMIZED]`，100% 精準區分三容器 RCU fast-path（p50 `3.2 µs`）、`O_CREAT` REF-walk 退化（p50 `12.6 µs`）與 `-ENOENT`（p50 `6.6 µs`），`18,000/18,000` 事件 `0 drops`。
    - `BPF_RB_NO_WAKEUP` 將 RingBuf 延遲由 `+23.6 µs` 降至 **`+822–954 ns`**（降逾 **25×**），緩衝區達 **`256 KB`** 起即可於 `177k–227k ev/s` 達成 `0.0%` 掉包。
12. **容器執行期安全代理（Mini-Tetragon 20 規則 ＋ `cgroup_bpf` 主動阻斷，80 輪全 `OK`）**：
    - 跨 5 大安全域 20 條中段規則（Uno `20/20 [OPTIMIZED]`）結合 `cgroup/connect4` 主動封鎖 port `9999`（`-EPERM`）；Benign 容器 `0` 誤報、Attacker 6/6 事件全數捕獲（`0 drops`）；全開 20 規則下 Uno 使 `read` 快 **`-36.9%`** 且 `openat` 全面領先。
13. **eBPF + Intel Icelake 硬體 vPMU 微架構診斷（30 輪全 `OK`，`mask=0x3f`）**：
    - 純 Ring-0 硬體計數器證實未掛探針時 Uno 多退休 **+25.8%–35.1%** 核心指令（執行 5B NOP）、L1-Icache misses 暴增 **+18.3%–45.5%**、iTLB misses 上升至 **+40.0%**，核心 IPC 升高（`+9%–24%`）但淨核心週期仍增加 **+9.3%–15.4%**。
14. **研究動機實測 — Linux 現有 Boosting 與 Jump-Optimization 限制量化（110 輪全 `OK`，`__x64_sys_pread64()` 內 5 種狀態）**：
    - 全核心 `.text`（`2.85M` 真實函式指令，依 `can_boost()`／`can_optimize()`／`__ex_table` 精確判定）：原版 Linux 僅 **51.40%** 可免 trap（**20.04%** 為 Boost-Only，其中 `18.87%` 因 `<5B` 空間／基本塊邊界／後續不可 boost 無法寫入 `0xe9 jmp`；**28.56%** 為 Non-Boostable）；Uno 將總 trapless 覆蓋率推升至 **95.87%**（含連鎖解鎖 `+17.0%` 原生 Jump-Opt）。
    - 同函式 `__x64_sys_pread64()` 實機量測（空 handler Δp50）：Baseline 呈現 `Jump-Opt (+101 ns, 1.0×)` → `Boost-Only <5B 跨基本塊/撞 js (+232–244 ns, 2.3–2.4×)` → `Non-Boostable callq (+283 ns, 2.8×)` → `No-Opt Grp3 0xf6 (+437 ns, 4.3×)` 階梯斷崖；Uno 使全部 5 狀態皆 `[OPTIMIZED]` 且壓平於 **`+114–123 ns`**（圖 18：[linux_opt_limitations_motivation.png](results/linux_opt_limitations_motivation.png)）。

---

## 目錄結構

- `atc24-uno-kprobe/`：作者原始 repo（commit `c026cf9ae`，**完全未修改**）
- `Dockerfile.uno-build`：低記憶體 `Release` 版外層建置映像定義（取代 32 GB RAM 需求之 `RelWithDebInfo`，編譯完整 `X86KprobeOpt` pass 與 Linux `LLVM=1` 所需工具）
- `Dockerfile.bench`、`Dockerfile.guest`、`Dockerfile.plot`：容器 benchmark、共用 guest rootfs 與繪圖環境映像
- `src/`：依功能模組化拆分為 5 個獨立子目錄（總覽見 [src/README.md](src/README.md)，頂層 `Makefile` 統一編譯）：
  - `src/core_bench/`：基礎 Syscall 延遲基準（7 種 syscall）與單點／多掛點 cgroup v2 Kprobe 追蹤
  - `src/hook_spectrum/`：8 模式 eBPF Hook 效能光譜與 4 階漸進式 Handler 開銷拆解
  - `src/midfunc_observe/`：函式中段 VFS 路徑觀測、核心內 `log2` 延遲直方圖與 Mini-Opensnoop RingBuf
  - `src/runtime_security/`：Mini-Tetragon 20 條中段安全規則與 `cgroup/connect4` 主動網路阻斷
  - `src/pmu_diagnosis/`：eBPF + Intel Icelake 硬體 vPMU（`PERF_EVENT_ARRAY`）靜態成本微架構診斷
- `scripts/`：核心建置與基礎腳本（`build_kernels.sh`、`run_microbench.sh`、`verify_probe*.sh`、`build_guest_rootfs.sh`、`run_guest.sh`、`run_experiment.sh`、`run_all_experiments.sh`）、延伸與進階管線（`analyze_kprobe_coverage.py`、`find_{multiprobe,nonemul,midfunc,security}_sites.py`、`run_{extended,blindspot,midfunc,secpmu}_{guest,pipeline}.sh`）、繪圖腳本（`plot.py`、`plot_blindspots.py`、`plot_midfunc.py`、`plot_secpmu.py`）
- `build/baseline/`、`build/baseline-clang16/` 與 `build/uno/`：各自保留 `bzImage`、`vmlinux`、`.config`、`kprobe_example.ko` 與 `toolchain_info.txt`
- `guest/`：共用 `rootfs.ext4` 與離線 `virtualfp-bench.tar`
- `results/`：原始 CSV（`raw/`）、12 份輪次統計 CSV 與 9 份 JSON 摘要、**17 張視覺化圖表**（每張圖表的測量指標與功能解析詳見 [results/environment_and_conclusion.md](results/environment_and_conclusion.md) 第 12 節）、活體反組譯與攻防證據（`evidence/`）與完整分析結論（`environment_and_conclusion.md`）

---

## 可照貼之完整重跑步驟

以下清楚標示每道指令的執行環境：`[主機]`、`[外層建置容器]` 或 `[QEMU Guest]`。

### 階段 0：建置外層建置容器、專題執行檔與共用 Guest Rootfs

`[主機]`（第一次設定時，另外下載作者的 artifact 並切換到本專題使用的版本）：
```bash
cd ~/VirtualFP
git clone https://github.com/hardos-ebpf-fuzzing/atc24-uno-kprobe.git
git -C atc24-uno-kprobe checkout --detach c026cf9aeae217e28d857aebd4a5d15110d83608
```

`[主機]`（於 tmux 內建置 `uno-kprobe:latest` 並將完整日誌寫至 `~/VirtualFP/uno-build.log`）：
```bash
cd ~/VirtualFP/atc24-uno-kprobe
CMAKE_BUILD_PARALLEL_LEVEL=2 docker build --progress=plain \
  -f ~/VirtualFP/Dockerfile.uno-build \
  -t uno-kprobe:latest . 2>&1 | tee ~/VirtualFP/uno-build.log
```

`[主機]`（編譯 `src/core_bench/` 基礎工具並建置 `virtualfp-bench:latest`、共用 `guest/rootfs.ext4` 與 `virtualfp-plot:latest`）：
```bash
cd ~/VirtualFP
./scripts/build_guest_rootfs.sh
docker build -f Dockerfile.plot -t virtualfp-plot:latest .
```

### 階段 1：獨立建置雙核心並重現作者 microbenchmark

`[主機]`（啟動外層建置容器，掛載 `/dev/kvm` 與專案目錄）：
```bash
docker run --rm -it --device=/dev/kvm -e TERM=xterm \
  -v ~/VirtualFP:/work \
  uno-kprobe:latest bash
```

`[外層建置容器]`（分別建置 `build/baseline/`、`build/uno/` 與 `/work/build/test`，並重現作者 microbenchmark）：
```bash
JOBS=3 /work/scripts/build_kernels.sh all
/work/scripts/run_microbench.sh
```

### 階段 2：反組譯驗證掛點並收集活體 GDB Trap vs. NOP-opt 證據

`[外層建置容器]`（反組譯兩份 `vmlinux` 的 `do_filp_open()`，接著啟動 QEMU/KVM + GDB stub 驗證 `int3` 與 `call kprobe_nop_tramp` 並跑普通行程 5,000 次 `openat()`）：
```bash
/work/scripts/verify_probe.sh do_filp_open path_openat
/work/scripts/verify_probe_runtime.sh baseline do_filp_open openat
/work/scripts/verify_probe_runtime.sh uno do_filp_open openat
```

### 階段 3：容器 A（10,000 次）與 B（50,000 次）計數正確性驗證

`[外層建置容器]`（自動以共用 `guest/rootfs.ext4` 依序啟動 Baseline 與 Uno guest，並彙整 `results/container_counts.json`）：
```bash
/work/scripts/run_all_experiments.sh stage3
```

（若想於互動式 `[QEMU Guest]` 內手動重跑單顆核心）：
```bash
# Baseline（offset 0x9a）
KERNEL_TAG=baseline SYMBOL=do_filp_open OFFSET=0x9a ITERS_A=10000 ITERS_B=50000 \
  /work/scripts/run_experiment.sh verify-containers

# Uno（offset 0xb0）
KERNEL_TAG=uno SYMBOL=do_filp_open OFFSET=0xb0 ITERS_A=10000 ITERS_B=50000 \
  /work/scripts/run_experiment.sh verify-containers
```

### 階段 4：正式效能實驗（A0 / A1 / B0 / B1 各 10 輪交錯）與產圖

`[外層建置容器]`（依序於 Baseline 與 Uno guest 執行 10 輪交錯 OFF/ON 量測，每輪 50,000 次 `openat()`、固定 CPU 1）：
```bash
ROUNDS=10 BENCH_ITERS=50000 CPU_ID=1 /work/scripts/run_all_experiments.sh stage4
```

`[主機]`（產出全部 10 張視覺化圖表與統計摘要 JSON）：
```bash
docker run --rm -u $(id -u):$(id -g) -v ~/VirtualFP:/work virtualfp-plot:latest \
  python3 /work/scripts/plot.py --results-dir /work/results
```

### 階段 5（延伸實驗）：同編譯器控制組、覆蓋率掃描、多探針、多容器吞吐量與 Mini-LEBench

`[主機]`（先編譯未修改官方 `clang-16` 控制核心 `build/baseline-clang16/`，再以背景 `tmux` 一鍵執行全部 5 項延伸實驗並重繪 10 張圖表）：
```bash
docker run --rm --name vfp-build-clang16 -e JOBS=3 -v ~/VirtualFP:/work uno-kprobe:latest \
  /work/scripts/build_kernels.sh baseline-clang16

tmux new-session -d -s virtualfp-exp "~/VirtualFP/scripts/run_extended_pipeline.sh"
cat ~/VirtualFP/results/pipeline_status.txt
```

### 階段 6 – 8（進階 eBPF 深度評測管線）：盲點拆解、中段觀測、Mini-Tetragon 安全與硬體 vPMU 診斷

`[主機]`（可依序獨立重跑各主題完整實驗並自動產出第 11 – 17 張視覺化圖表）：
```bash
# 階段 6：極短 Syscall 雙次陷阱、7 類 Hook 效能光譜與 4 階 Handler 歸因（430 輪 → 圖 11–13）
~/VirtualFP/scripts/run_blindspot_pipeline.sh

# 階段 7：三容器 VFS 中段分流、核心內直方圖與 Mini-Opensnoop RingBuf 壓力掃描（80 輪 → 圖 14–15）
~/VirtualFP/scripts/run_midfunc_pipeline.sh

# 階段 8：Mini-Tetragon 20 規則＋cgroup/connect4 主動阻斷與 Intel vPMU 診斷（110 輪 → 圖 16–17）
~/VirtualFP/scripts/run_secpmu_pipeline.sh

# 研究動機實測：Linux Boosting 與 Jump-Optimization 限制量化（全核心靜態掃描＋110 輪實機 → 圖 18）
python3 ~/VirtualFP/scripts/analyze_linux_opt_limits.py ~/VirtualFP
~/VirtualFP/scripts/run_linux_opt_pipeline.sh run
~/VirtualFP/scripts/run_linux_opt_pipeline.sh plot
```
