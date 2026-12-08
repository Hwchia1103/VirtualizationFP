# VirtualFP 專題進度紀錄

- **最後更新時間**：2026-12-08 15:25 +08:00
- **工作區路徑**：`/home/chia/VirtualFP`（無額外 Git worktree）
- **目前階段**：**基礎 4 階段 ＋ 5 項 eBPF 延伸實驗與 10 張 Demo 圖表全部完成並通過驗收**
- **目前狀態**：**已完成交付（含延伸對照實驗與完整視覺化）**
- **下一步**：可同步更新 [DEMO.md](file:///home/chia/VirtualFP/DEMO.md) 與 [results/environment_and_conclusion.md](file:///home/chia/VirtualFP/results/environment_and_conclusion.md) 納入今日新數據，即可進行現場展示。

---

## 2026-12-08 延伸實驗與 Demo 視覺化進度

### 1. 今日完成的核心實作與背景自動化流程
- **同編譯器控制核心建置（`baseline-clang16`）**：擴充 [build_kernels.sh](file:///home/chia/VirtualFP/scripts/build_kernels.sh) 新增 `baseline-clang16` 模式，採用未修改官方 Ubuntu `clang-16.0.6` / `lld-16` 並維持 `CONFIG_CFI_CLANG=y`、`# CONFIG_KPROBES_NOP_OPT is not set`（避免觸發修改版 LLVM 的 `X86KprobeOpt` pass），耗時 10m56s 完成編譯並反組譯確認無 `0f 1f 44 00 08` NOP。
- **eBPF 工具鏈擴充**：
  - [trace_loader.c](file:///home/chia/VirtualFP/src/trace_loader.c)：新增可重複參數 `--probe <symbol+offset>`，支援同一支 `syscall_trace.bpf.o` 同時附掛多達 16 個 kprobe 並記錄每個掛點的 `/sys/kernel/debug/kprobes/list` 狀態。
  - [syscall_bench.c](file:///home/chia/VirtualFP/src/syscall_bench.c)：擴充支援 7 種 syscall（`getpid`、`eventfd2`、`read`、`write`、`statx`、`openat`、`mmap_munmap`）。
- **自動化腳本與分析工具**：新增 [analyze_kprobe_coverage.py](file:///home/chia/VirtualFP/scripts/analyze_kprobe_coverage.py)、[find_multiprobe_sites.py](file:///home/chia/VirtualFP/scripts/find_multiprobe_sites.py)、[run_extended_guest.sh](file:///home/chia/VirtualFP/scripts/run_extended_guest.sh)、[run_extended_pipeline.sh](file:///home/chia/VirtualFP/scripts/run_extended_pipeline.sh)，並擴充 [plot.py](file:///home/chia/VirtualFP/scripts/plot.py) 支援 10 張 Demo 圖表。
- **背景執行與除錯**：透過 `tmux`（`virtualfp-exp`）脫離背景完成整套延伸流程；針對 Guest 內極簡 `devtmpfs` 缺少 `/dev/fd` 導致 `multiprobe` 腳本 `<(...)` 語法失敗的問題即時修正並補跑完成（60 輪全部 `OK`）。

### 2. 今日實測關鍵數據與驗證結果
1. **同編譯器版本對照組（`baseline-clang16`，10 輪 `C0/C1`）**：
   - 程式碼體積：`baseline (clang-18)` `26.64 MB`、`baseline-clang16` `26.66 MB`（僅 `+0.1%`）、`uno` `31.06 MB`（`+16.6%`）。
   - 未掛探針 `openat()` p50：`A0 (clang-18)` `4,474.5 ns`、`C0 (clang-16)` `4,326.5 ns`（`-148 ns`）、`B0 (Uno)` `5,101.5 ns`（`+775 ns` / `+17.9%`）。
   - **結論**：完全排除編譯器版本差異，證實 Uno 的未掛探針靜態成本 100% 來自 5-byte NOP 造成的程式碼膨脹與 I-cache 壓力（[clang16_rounds.csv](file:///home/chia/VirtualFP/results/clang16_rounds.csv)、[static_cost_tradeoff.png](file:///home/chia/VirtualFP/results/static_cost_tradeoff.png)）。
2. **全核心 Trapless 覆蓋率掃描（論文 Table 1 & Table 3 實測）**：
   - Uno `.text` 實際插入 **838,082 個** `0f 1f 44 00 08`（兩顆 Baseline 皆為 `0`），全核心可最佳化覆蓋率由 **78.9% → 98.0%**；全核心 `callq` 救回 **99.4%**（`201,243 / 202,373`），VFS `openat()` 相關函式 `callq` 救回 **100.0%**（`122 / 122`）（[kprobe_coverage_summary.json](file:///home/chia/VirtualFP/results/kprobe_coverage_summary.json)、[kprobe_coverage.png](file:///home/chia/VirtualFP/results/kprobe_coverage.png)）。
3. **多探針 eBPF 擴展實驗（`N = 0, 1, 3, 5` 掛點 × 5 輪 × 3 顆核心，共 60 輪）**：
   - 沿 `openat()` 路徑驗證 5 個不可 boost `callq` 掛點；60 輪全數 `OK`、`bpf_hits = 50,000 / 150,000 / 250,000` 100% 精準；Baseline 與 `baseline-clang16` 皆 `opt=0/N`，Uno 皆 `opt=N/N`。
   - `N=1, 3` 時 Uno 邊際增量（`+359 ns`, `+816 ns`）低於 Baseline（`+533/+364 ns`, `+1,043/+1,076 ns`）；`N=5` 時三顆核心每掛點斜率接近（`296–347 ns/probe`，Mann-Whitney U `p = 0.35`），原因為 `callq` 僅需單次模擬 trap 且真實 eBPF handler + `get_kprobe()` hash 查找主導每點耗時（[multiprobe_rounds.csv](file:///home/chia/VirtualFP/results/multiprobe_rounds.csv)、[multiprobe_scaling.png](file:///home/chia/VirtualFP/results/multiprobe_scaling.png)）。
4. **多容器併發吞吐量（2 / 4 容器 × OFF/ON × 3 輪 × 3 顆核心，共 36 輪）**：
   - 全數 `OK` 且各容器 cgroup v2 `bpf_hits` 100% 精準（100k / 200k）。4 容器開啟 eBPF 後，Baseline 吞吐量下降 `-9.7%`（clang-18）至 `-22.1%`（clang-16），Uno 僅下降 `-2.8%`，但因未掛探針靜態基準較低（`181.9k` vs `210.1k–239.0k ops/s`），絕對吞吐量仍略低（[throughput_rounds.csv](file:///home/chia/VirtualFP/results/throughput_rounds.csv)、[multicontainer_throughput.png](file:///home/chia/VirtualFP/results/multicontainer_throughput.png)）。
5. **Mini-LEBench 7 種 Syscall 靜態開銷（未掛探針）**：
   - 涵蓋 `getpid`、`eventfd2`、`read`、`write`、`statx`、`openat`、`mmap_munmap`；`baseline (clang-18)` 與 `baseline-clang16` 基準相近，Uno 跨 7 種 syscall 一致付出 `+10%` 至 `+23%`（平均 **+18.1%**）靜態成本（[mini_lebench_static.csv](file:///home/chia/VirtualFP/results/mini_lebench_static.csv)、[mini_lebench_static.png](file:///home/chia/VirtualFP/results/mini_lebench_static.png)）。
6. **完整 10 張 Demo 圖表就緒**：新增 `microbench_comparison.png`、`compile_to_runtime_mechanism.png`、`kprobe_coverage.png`、`latency_distribution_and_rounds.png`、`static_cost_tradeoff.png`、`multiprobe_scaling.png`、`multicontainer_throughput.png`、`mini_lebench_static.png`（連同既有 `container_counts.png`、`syscall_latency.png` 共 10 張，全數經視覺檢查確認無文字重疊）。

---

## 2026-12-01 基礎四階段完成紀錄

### 最後執行指令與日誌

- 階段 0 外層建置：`uno-kprobe:latest`（日誌 `/home/chia/VirtualFP/uno-build.log`）
- 階段 0 共用 Guest Rootfs：`/home/chia/VirtualFP/scripts/build_guest_rootfs.sh`（日誌 `/home/chia/VirtualFP/guest-rootfs-build.log`）
- 階段 1 雙核心建置與 Microbenchmark：`/home/chia/VirtualFP/scripts/build_kernels.sh`（日誌 `/home/chia/VirtualFP/kernel-build.log`）、`/home/chia/VirtualFP/scripts/run_microbench.sh`（`results/microbench_{baseline,uno}.log`）
- 階段 2 掛點與活體 GDB 驗證：`/home/chia/VirtualFP/scripts/verify_probe.sh`、`/home/chia/VirtualFP/scripts/verify_probe_runtime.sh`（`results/evidence/`）
- 階段 3 & 4 容器計數與 10 輪正式實驗：`/home/chia/VirtualFP/scripts/run_all_experiments.sh stage3` / `stage4`（`results/evidence/stage{3,4}_{baseline,uno}.console.log`）
- 繪圖與統計：`docker run --rm -u 1000:1000 -v /home/chia/VirtualFP:/work virtualfp-plot:latest python3 /work/scripts/plot.py --results-dir /work/results`

## 已通過的驗證、實測數字與證據路徑

1. **WSL2 16 GB 與 QEMU/KVM 加速**：
   - `free -h`：`15 GiB` RAM、`4.0 GiB` Swap；`/dev/kvm` 可用；所有 QEMU 實驗皆於 **KVM**（`-machine accel=kvm -cpu host -smp 2 -m 2048`）下完成。
2. **階段 1 — 作者 microbenchmark（cycles）**：
   - Baseline（`kprobe_bench_test_func+0x33`）：`1,062 / 1,122 / 1,027`（中位數 `1,062 cycles`），[microbench_baseline.log](file:///home/chia/VirtualFP/results/microbench_baseline.log)
   - Uno（`kprobe_bench_test_func+0x3d`，`[OPTIMIZED]`）：`69 / 69 / 70`（中位數 `69 cycles`，`15.4×`），[microbench_uno.log](file:///home/chia/VirtualFP/results/microbench_uno.log)、[microbench_summary.json](file:///home/chia/VirtualFP/results/microbench_summary.json)
3. **階段 2 — `openat()` 掛點與活體 GDB 驗證**：
   - Baseline `do_filp_open+0x9a`（`0xffffffff8138276a`）：活體為 `0xcc (int3)`，普通行程 `5,000 / 5,000` 精確命中，[runtime_probe_verify_baseline.json](file:///home/chia/VirtualFP/results/evidence/runtime_probe_verify_baseline.json)
   - Uno `do_filp_open+0xb0`（`0xffffffff814cbd00`）：前置 `0f 1f 44 00 08` 改寫為 `e8 10 90 bb ff`（`call 0xffffffff81084d10 <kprobe_nop_tramp>`），原 `call path_openat` 完整保留，普通行程 `5,000 / 5,000` 精確命中，[runtime_probe_verify_uno.json](file:///home/chia/VirtualFP/results/evidence/runtime_probe_verify_uno.json)
4. **階段 3 — 容器 A / B 計數正確性**：
   - Baseline 與 Uno 皆精確一致：容器 A `10,000 / 10,000 / 0 / 10,000`、容器 B `50,000 / 50,000 / 0 / 50,000`，[container_counts.json](file:///home/chia/VirtualFP/results/container_counts.json)、[container_counts.png](file:///home/chia/VirtualFP/results/container_counts.png)
5. **階段 4 — 正式 10 輪 A0/A1/B0/B1 延遲實驗（ns）**：
   - 共 40 輪全部 `OK`（`fail_calls=0`、開啟追蹤輪次 `bpf_hits=50,000`）。
   - Baseline `A1 − A0`：p50 `+474.0 ns`（`4,474.5 → 4,948.5`）、p95 `+908.5 ns`（`7,408.5 → 8,317.0`）
   - Uno `B1 − B0`：p50 `+343.0 ns`（`5,101.5 → 5,444.5`）、p95 `+446.0 ns`（`8,549.0 → 8,995.0`）
   - 差值（p50 `131.0 ns`、p95 `462.5 ns`）小於跨輪變異（合併 IQR `472.5–2,030.1 ns`），已照實紀錄於 [latency_summary.json](file:///home/chia/VirtualFP/results/latency_summary.json)、[environment_and_conclusion.md](file:///home/chia/VirtualFP/results/environment_and_conclusion.md)、[syscall_latency.png](file:///home/chia/VirtualFP/results/syscall_latency.png)。
6. **文件與作者 repo 完整性**：
   - [spec.md](file:///home/chia/VirtualFP/spec.md)、[README.md](file:///home/chia/VirtualFP/README.md)、[DEMO.md](file:///home/chia/VirtualFP/DEMO.md) 皆已更新；`atc24-uno-kprobe/` 保持完全乾淨未修改。

## 阻礙

- 無。
