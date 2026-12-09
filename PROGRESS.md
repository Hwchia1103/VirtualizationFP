# VirtualFP 專題進度紀錄

- **最後更新時間**：2026-12-09 16:58 +08:00
- **工作區路徑**：`/home/chia/VirtualFP`（無額外 Git worktree）
- **目前階段**：**全 4 大類 eBPF 深度延伸實驗（基礎 4 階段 ＋ 延伸 5 項 ＋ 盲點 3 項 ＋ 中段觀測 ＋ 執行期安全 ＋ 硬體 vPMU 診斷，共 17 張視覺化圖表）與 `src/` 5 模組重構全部完成**
- **目前狀態**：**已完成交付**
- **下一步**：可直接依據 [results/environment_and_conclusion.md](file:///home/chia/VirtualFP/results/environment_and_conclusion.md)、[src/README.md](file:///home/chia/VirtualFP/src/README.md) 與 17 張圖表進行展示或報告撰寫。

---

## 2026-12-09 (Part 3) 執行期安全（Mini-Tetragon ＋ `cgroup_bpf`）、Intel vPMU 診斷與 `src/` 模組化重構

- **Item 3（容器執行期安全，80 輪擴展 ＋ 攻防示範全 `OK`）**：
  - 跨 5 大安全域（`FILE_OPEN`、`FILE_IO`、`EXECVE`、`PRIVILEGE`、`ESCAPE`）附掛 20 條中段探針（Uno 全 `20/20 [OPTIMIZED]`），結合 `CONFIG_CGROUP_BPF=y` 的 `cgroup/connect4` 與 `cgroup_skb/egress`。
  - Benign 容器 `5,504` 次規則靜默過濾（`0 alerts`）；Attacker 容器精準抓到 6 筆事件（`/etc/shadow`、`/bench/secret_key`、`bprm_execve`、`commit_creds`、`mount`/`unshare` 逃逸，且連線 port `9999` 遭 `cgroup/connect4` 主動 `-EPERM` 阻斷，`0 drops`）。
  - 全開 20 條安全規則下：`read()` Uno 快 **-978 ns（-36.9%，`1,669` vs `2,647 ns`）**；`openat()` Uno 在 6/12/20 規則下**全面反超絕對延遲**（`6,244–6,578` vs `6,609–6,640 ns`）。
- **Item 4（Intel Icelake 硬體 vPMU 靜態開銷診斷，30 輪全 `OK`，`mask=0x3f`）**：
  - 以 `BPF_MAP_TYPE_PERF_EVENT_ARRAY` ＋ `bpf_perf_event_read_value()` 量測純 Ring-0 未掛探針 Syscall：Uno 跨 5 種 syscall 多退休 **+25.8%–35.1%** 核心指令（執行 5B NOP）、L1-Icache misses 暴增 **+18.3%–45.5%**、iTLB misses 上升至 **+40.0%**，Branch Misses 幾乎不變；雖因現代前端高寬度吞吐 NOP 使核心 IPC 反而升高（`+9%–24%`），I-cache/iTLB 壓力仍導致純核心 Cycles 上升 **+9.3%–15.4%**。
- **`src/` 模組化重構**：依功能拆分為 `src/core_bench/`、`src/hook_spectrum/`、`src/midfunc_observe/`、`src/runtime_security/`、`src/pmu_diagnosis/` 共 5 個獨立子目錄，各附專屬 `Makefile` 與 `README.md`（並同步更新 [src/README.md](file:///home/chia/VirtualFP/src/README.md)、[Dockerfile.bench](file:///home/chia/VirtualFP/Dockerfile.bench) 與所有 `scripts/` 路徑）。
- **新產出資料與圖表**：[runtime_sec_scaling.csv](file:///home/chia/VirtualFP/results/runtime_sec_scaling.csv)、[pmu_static_diagnosis.csv](file:///home/chia/VirtualFP/results/pmu_static_diagnosis.csv)、[secpmu_summary.json](file:///home/chia/VirtualFP/results/secpmu_summary.json)、[runtime_security_tetragon.png](file:///home/chia/VirtualFP/results/runtime_security_tetragon.png)、[pmu_static_cost_diagnosis.png](file:///home/chia/VirtualFP/results/pmu_static_cost_diagnosis.png)。

---

## 2026-12-09 (Part 2) 函式中段深度觀測、核心內直方圖與 Mini-Opensnoop RingBuf 串流

- **新增元件與腳本**：
  - [src/midfunc_observe/midfunc_common.h](file:///home/chia/VirtualFP/src/midfunc_observe/midfunc_common.h)、[src/midfunc_observe/midfunc_observe.bpf.c](file:///home/chia/VirtualFP/src/midfunc_observe/midfunc_observe.bpf.c)、[src/midfunc_observe/midfunc_loader.c](file:///home/chia/VirtualFP/src/midfunc_observe/midfunc_loader.c)、[src/midfunc_observe/open_workload.c](file:///home/chia/VirtualFP/src/midfunc_observe/open_workload.c)。
  - [scripts/find_midfunc_sites.py](file:///home/chia/VirtualFP/scripts/find_midfunc_sites.py)、[scripts/run_midfunc_guest.sh](file:///home/chia/VirtualFP/scripts/run_midfunc_guest.sh)、[scripts/run_midfunc_pipeline.sh](file:///home/chia/VirtualFP/scripts/run_midfunc_pipeline.sh)、[scripts/plot_midfunc.py](file:///home/chia/VirtualFP/scripts/plot_midfunc.py)。
- **關鍵實測結果（全數 `OK`、無鎖 `inflight` array 零 lockdep 警告）**：
  1. **三容器併發 VFS 內部路徑深度觀測（Uno 三條中段掛點全 `[OPTIMIZED]`）**：Container A（`/bench/fast_target`, `O_RDONLY`）10,000/10,000 走 RCU fast-path（核心內直方圖 p50 `3,187 ns`）；Container B（`/bench/create_ref`, `O_CREAT|O_RDWR`）5,000/5,000 命中內聯 `open_last_lookups()` → `path_openat+0x250 [OPTIMIZED]` REF-walk 退化（p50 `12,575 ns`，慢 4×）；Container C（`/bench/missing_secret`）3,000/3,000 精準捕捉 `err_code=-2 (-ENOENT)`（p50 `6,588 ns`）；18,000 筆 RingBuf 事件 `0 drops`。
  2. **核心內直方圖與 RingBuf 傳遞模式（50 輪全 `OK`）**：`midfunc_hist`（Baseline `+709 ns` / Uno `+737 ns`）幾乎與無法辨識 RCU/REF 的 `fentry+fexit`（`+840 / +717 ns`）同價；加入 128-byte Mini-Opensnoop RingBuf 搭配 `BPF_RB_NO_WAKEUP` 僅 `+822 / +954 ns`（`0 drops`），相較預設 `flag=0` 喚醒（`+23.6 / +23.7 µs`）將 RingBuf 開銷降低逾 **25×**。
  3. **高頻 RingBuf 掉包率壓力掃描（30 輪 × 100k 事件，全 `OK`）**：`16 KB` 掉包 `86.9–89.7%` → `64 KB` 掉包 `49.3–59.1%` → **`256 KB` 起即達 `0.0%` 掉包**並穩定維持 `177k–227k events/s`。
- **新產出資料與圖表**：[midfunc_obs_rounds.csv](file:///home/chia/VirtualFP/results/midfunc_obs_rounds.csv)、[ringbuf_drop_sweep.csv](file:///home/chia/VirtualFP/results/ringbuf_drop_sweep.csv)、[midfunc_summary.json](file:///home/chia/VirtualFP/results/midfunc_summary.json)、[midfunc_vfs_observability.png](file:///home/chia/VirtualFP/results/midfunc_vfs_observability.png)、[midfunc_hist_and_ringbuf.png](file:///home/chia/VirtualFP/results/midfunc_hist_and_ringbuf.png)。

---

## 2026-12-09 評測盲點補齊實驗（430 輪全部 OK ＋ 3 張新圖表）

- **新增程式碼與自動化腳本**：
  - [src/hook_spectrum/spectrum_common.h](file:///home/chia/VirtualFP/src/hook_spectrum/spectrum_common.h)、[src/hook_spectrum/ebpf_spectrum.bpf.c](file:///home/chia/VirtualFP/src/hook_spectrum/ebpf_spectrum.bpf.c)、[src/hook_spectrum/spectrum_loader.c](file:///home/chia/VirtualFP/src/hook_spectrum/spectrum_loader.c)（支援 8 種 eBPF 模式：`kprobe_empty`、`kprobe_array`、`kprobe_cgroup_hash`、`kprobe_ringbuf`、`tp_openat`、`raw_tp_openat`、`fentry`、`kprobe_multi`）。
  - [scripts/find_nonemul_sites.py](file:///home/chia/VirtualFP/scripts/find_nonemul_sites.py)、[scripts/run_blindspot_guest.sh](file:///home/chia/VirtualFP/scripts/run_blindspot_guest.sh)、[scripts/run_blindspot_pipeline.sh](file:///home/chia/VirtualFP/scripts/run_blindspot_pipeline.sh)、[scripts/plot_blindspots.py](file:///home/chia/VirtualFP/scripts/plot_blindspots.py)。
- **關鍵實測結果（同編譯器 `baseline-clang16` vs. `uno`，430 輪全數 `OK`、200 萬筆 RingBuf 0 drops）**：
  1. **極短 Syscall ＋ 不可模擬（雙次 `#BP+#DB`）多探針反超**：`getpid`（`N=1`: 633 vs 455 ns, `-28.1%`; `N=2`: 1,074 vs 692 ns, `-35.6%`）、`read`（`N=1`: 845 vs 668 ns, `-20.9%`; `N=5`: 2,618 vs 1,629 ns, `-37.8%`）、`openat`（`N=5`: 6,314 vs 6,118 ns，**正式交叉反超 `N* ≈ 4.33`**）。斜率穩定呈現 Baseline `+446–494 ns/probe` vs. Uno `+239–306 ns/probe`（1.61–1.87×）。
  2. **完整 eBPF Hook 光譜**：在 `read` 上，Baseline 入口 hook 為 `+165–198 ns`、中段 `callq` 為 `+312 ns`、中段不可模擬躍升至 `+469 ns`；而 Uno 中段（`+236–238 ns`）與入口 `kprobe [FTRACE]`（`+247 ns`）／`kprobe.multi`（`+240 ns`）幾乎無異，僅距 `fentry`（`+215 ns`）約 23 ns。
  3. **漸進式 Handler 開銷歸因**：在 `read` 上，`empty` 隔離出純探針觸發成本為 Baseline 雙次 trap **`+421 ns`**、單次 `callq` **`+269 ns`** vs. Uno **`+117–119 ns`**（**3.5× / 2.3×**）；`array` 幾乎零成本（`+1–7 ns`）；`cgroup_hash` 加 `+27–115 ns`；`ringbuf` 於高頻 `read` 加 `+96–238 ns`，但於 5 µs 間隔的 `openat` 觸發跨 vCPU epoll IPI 暴增至 `+22.8–27.4 µs`。
- **新產出資料與圖表**：[nonemul_scaling_rounds.csv](file:///home/chia/VirtualFP/results/nonemul_scaling_rounds.csv)、[hook_spectrum_rounds.csv](file:///home/chia/VirtualFP/results/hook_spectrum_rounds.csv)、[handler_attribution_rounds.csv](file:///home/chia/VirtualFP/results/handler_attribution_rounds.csv)、[blindspot_summary.json](file:///home/chia/VirtualFP/results/blindspot_summary.json)、[nonemul_short_syscall_scaling.png](file:///home/chia/VirtualFP/results/nonemul_short_syscall_scaling.png)、[ebpf_hook_spectrum.png](file:///home/chia/VirtualFP/results/ebpf_hook_spectrum.png)、[ebpf_handler_attribution.png](file:///home/chia/VirtualFP/results/ebpf_handler_attribution.png)。

---

## 2026-12-08 延伸實驗與 Demo 視覺化進度

### 1. 今日完成的核心實作與背景自動化流程
- **同編譯器控制核心建置（`baseline-clang16`）**：擴充 [build_kernels.sh](file:///home/chia/VirtualFP/scripts/build_kernels.sh) 新增 `baseline-clang16` 模式，採用未修改官方 Ubuntu `clang-16.0.6` / `lld-16` 並維持 `CONFIG_CFI_CLANG=y`、`# CONFIG_KPROBES_NOP_OPT is not set`（避免觸發修改版 LLVM 的 `X86KprobeOpt` pass），耗時 10m56s 完成編譯並反組譯確認無 `0f 1f 44 00 08` NOP。
- **eBPF 工具鏈擴充**：
  - [trace_loader.c](file:///home/chia/VirtualFP/src/core_bench/trace_loader.c)：新增可重複參數 `--probe <symbol+offset>`，支援同一支 `syscall_trace.bpf.o` 同時附掛多達 16 個 kprobe 並記錄每個掛點的 `/sys/kernel/debug/kprobes/list` 狀態。
  - [syscall_bench.c](file:///home/chia/VirtualFP/src/core_bench/syscall_bench.c)：擴充支援 7 種 syscall（`getpid`、`eventfd2`、`read`、`write`、`statx`、`openat`、`mmap_munmap`）。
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
