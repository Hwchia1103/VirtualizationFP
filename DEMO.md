# 4–5 分鐘現場 Demo 流程（含 18 張視覺化圖表串講與 Q&A 備援）

本流程對應 [spec.md](spec.md) 第 6 節與全系列實驗結果。建議事先保留 `results/` 中的完整量測數據與 **18 張圖表**（各圖表的測量指標與功能解析詳見 [results/environment_and_conclusion.md](results/environment_and_conclusion.md) 第 12 節），主簡報順著 **「Linux 現有優化（Boosting / Jump-Opt）的實測不足 → 為何復現 Uno-kprobe → 微基準與活體 GDB 驗證 → 容器 eBPF 實測與系統取捨」** 的論文脈絡串講，並現場重跑一次容器 A/B 計數驗證。

---

## 主簡報時間分配（約 4.5 分鐘）

### 1. 研究動機（Linux 現有優化不足）、微基準與 Compile-to-Runtime 機制（0:00 – 1:30）
- **開場動機 — 展示 [results/linux_opt_limitations_motivation.png](results/linux_opt_limitations_motivation.png)**（順著 ATC '24 論文 §3.1 脈絡導出復現 Uno-kprobe 的理由）：
  - **Linux 兩大現有優化為何不夠？**（Panel A，全核心 `2.85M` 真實函式指令實測）：Linux 以 **Boosting** 消除第 2 次單步陷阱、以 **Jump-Optimization（5-byte `0xe9 jmp`）** 消除第 1 次斷點陷阱，但實測仍有 **48.6%** 指令無法免陷阱——其中 **28.6%** 不可 boost（`call`/`jmp`/`jcc`、Grp 2/3/4/5 ad-hoc 排除等），另有 **20.0%** 雖可 boost 卻因「指令 `< 5B` 跨基本塊邊界／撞上不可 boost 後續指令」或函式含間接跳躍／`__ex_table` 而無法寫入 `0xe9 jmp`（被迫退回 `Boost-Only`）。
  - **實機效能斷崖**（Panel B & C，同一函式 `__x64_sys_pread64()` 內 5 種狀態，110 輪全 `OK`）：Baseline 只有 5B `mov`（`+0x1e`）能 `[OPTIMIZED]`（空 handler `+101 ns`）；一旦換成 3B 短指令（`+0x6c` 緊鄰基本塊跳躍目標、`+0x37` 緊接 `js`），Jump-Opt 失效使開銷驟升 **2.3–2.4×**（`+232–244 ns`）；碰到不可 boost 的 `callq`（`+0x67`）與 Grp3 `0xf6`（`+0x54`）更飆升至 **2.8×（`+283 ns`）** 與 **4.3×（`+437 ns`）**。
  - **Uno-kprobe 的解法**：編譯期選擇性補插 5-byte NOP 後，Trapless 覆蓋率由 **51.4% 躍升至 95.9%**（含連帶解鎖 `+17.0%` 原生 Jump-Opt），且同一函式全部 5 種狀態皆 `[OPTIMIZED]`、純探針成本徹底壓平於 **`+114–123 ns`**——這正是我們復現並於真實容器 eBPF 場景深入驗證 Uno-kprobe 的核心理由。
- **展示 [results/microbench_comparison.png](results/microbench_comparison.png)**：
  - 說明比較目標：同一套 QEMU/KVM 硬體（`-smp 2 -m 2048 -cpu host`）、共用 `guest/rootfs.ext4`（`snapshot=on`）與同一容器映像 `virtualfp-bench:latest`。
  - 先決驗證（階段 1）：空 handler microbenchmark 下，Baseline（`int3`）中位數 `1,062 cycles`（~461 ns）、Uno（trapless `call`）中位數 `69 cycles`（~30 ns），達成 **15.4× 加速**（右圖獨立標示論文 Table 4 實體機參考值 `6,235 vs. 612 cycles`，不混用）。
- **展示 [results/compile_to_runtime_mechanism.png](results/compile_to_runtime_mechanism.png) 與 [results/kprobe_coverage.png](results/kprobe_coverage.png)**：
  - **編譯期（Compile-time）**：作者 LLVM MIR Pass（`X86KprobeOpt`）在全核心 `.text` 實際插入 **838,082 個** 5-byte NOP（`0f 1f 44 00 08`），全核心 `callq` 救回 **99.4%**，VFS `openat()` 函式 `callq` 救回 **100.0%**。
  - **執行期（Runtime）**：同一支 `libbpf` 載入器（`trace_loader.c`）附掛 `syscall_trace.bpf.o` 到 `do_filp_open` 的 `callq path_openat` 後，活體 GDB 證實 Baseline 寫入 `0xcc (int3)`，Uno 則將前置 NOP 改寫為 `e8 10 90 bb ff`（`call kprobe_nop_tramp`）且原 `callq path_openat` 完整無損。

### 2. 現場即時重跑：eBPF 容器 cgroup v2 計數驗證（1:15 – 2:15）
- **展示 [results/container_counts.png](results/container_counts.png)**：兩顆核心同時追蹤容器 A（10,000 次）與 B（50,000 次），userspace 呼叫、成功數與 eBPF kprobe hit 100% 一致（`fail = 0`）。
- **現場從 `[主機]` 一鍵重跑 Uno 核心容器計數驗證**（約 8 秒完成開機、啟動容器 A/B、掛載 eBPF 與對帳）：
  ```bash
  docker run --rm --device=/dev/kvm -v ~/VirtualFP:/work uno-kprobe:latest \
    /work/scripts/run_guest.sh uno /work/build/task_stage3_uno.sh
  ```
- **口述同步設計**：暖機與預開輸出檔完成後，才由容器外 `trace_loader` 解析 `/proc/<pid>/cgroup` 取得 cgroup v2 ID、附掛 eBPF kprobe 並清零 per-CPU map；批次結束以 `mkdir()` 通知、先取快照再卸載 probe，徹底排除啟動與暖機汙染。

### 3. 三核心靜態成本拆解：編譯器差異 vs. 純 5-Byte NOP 代價（2:15 – 3:15）
- **展示 [results/static_cost_tradeoff.png](results/static_cost_tradeoff.png)**：
  - 為回答「未掛探針時為何 `B0` 比 `A0` 慢？是否受 clang 18 vs 16 版本影響？」，我們額外以未修改官方 `clang-16.0.6`（無 NOP、同開 `CONFIG_CFI_CLANG=y`）重編第三顆控制核心 `baseline-clang16`。
  - **左圖（體積膨脹）**：`baseline-clang16` 與 `clang-18` 的 `vmlinux` text 幾乎相同（`26.66 vs 26.64 MB`，`+0.1%`），而 Uno 膨脹達 **+16.6%（31.06 MB）**，`path_openat()` 增大 **+50.0%**、`do_filp_open()` 增大 **+34.7%**。
  - **右圖（延遲拆解）**：未掛探針 `openat()` p50 中，`clang-16`（`4,326.5 ns`）反而比 `clang-18`（`4,474.5 ns`）快 `-148 ns`；**Uno 較同版本 `clang-16` 多出的 `+775 ns`（`+17.9%`）確認 100% 來自 838k 個 5-byte NOP 造成的 I-cache 靜態成本**。

### 4. 多探針 eBPF 擴展實驗與真實系統洞察（3:15 – 4:30）
- **展示 [results/multiprobe_scaling.png](results/multiprobe_scaling.png)**：
  - 沿 `openat()` 路徑同時掛載 `N = 0, 1, 3, 5` 個不可 boost 的 `callq` 掛點（60 輪全 `OK`、`bpf_hits = N × 50,000` 100% 精準；Baseline 皆 `opt=0/N`、Uno 皆 `opt=N/N`）。
  - **關鍵發現**：`N = 1, 3` 時 Uno 邊際開銷（`+359 / +816 ns`）低於 Baseline（`+364–533 / +1,043–1,076 ns`），但到 `N = 5` 時三顆核心斜率相近（`296–347 ns/probe`，Mann-Whitney U `p = 0.35`），且 Uno 總延遲仍高於 Baseline（`6,759 vs 5,693–5,763 ns`）。
  - **核心結論**：相較於空 handler 雙 trap 微基準（`15.4×`），真實 eBPF 容器追蹤掛在 `callq` 上僅觸發單次模擬 trap（`int3_emulate_call()`），加上每點必經 `get_kprobe()` hash 查找與 eBPF cgroup map 執行成本，因此 **Uno 必須部署在極高密度探針（如論文數百個 indirect call 的 KCFI）或雙 trap 非模擬指令熱路徑，才能跨過靜態 NOP 成本的損益兩平點**。

---

## 評審 Q&A 備用圖表（視提問即時切換）

| 評審可能提問 | 切換圖表 | 關鍵回答數據 |
|---|---|---|
| 「單掛點 10 輪實驗的完整數據與統計檢定為何？」 | [syscall_latency.png](results/syscall_latency.png) & [latency_distribution_and_rounds.png](results/latency_distribution_and_rounds.png) | `A1 − A0 = +474 ns`（p95 `+908.5 ns`）、`B1 − B0 = +343 ns`（p95 `+446 ns`）；200 萬筆樣本 eCDF 與逐輪配對 Mann-Whitney U `p = 0.94`，誠實報告單掛點差距小於 WSL2/KVM 輪次變異。 |
| 「多容器高併發下的吞吐量與計數準確性如何？」 | [multicontainer_throughput.png](results/multicontainer_throughput.png) | 2 / 4 容器併發共 36 輪全 `OK`，各容器 `bpf_hits` 100% 精準；4 容器開啟 eBPF 後 Baseline 吞吐量降 `-9.7%` 至 `-22.1%`，Uno 僅降 **`-2.8%`**（動態衝擊較小），但絕對吞吐量受限於靜態基準。 |
| 「靜態 NOP 成本是不是只有 `openat()` 才有？」 | [mini_lebench_static.png](results/mini_lebench_static.png) | 跨 7 種 syscall（`getpid`、`eventfd2`、`read`、`write`、`statx`、`openat`、`mmap_munmap`）未掛探針測試：`clang-18` 與 `clang-16` 幾乎重合，Uno 一致增加 **+10.4% 至 +23.3%**（平均 **+18.1%**，呼應論文 LEBench 約 +10%）。 |
| 「怎麼證明不是 Linux 一般 `0xe9` jump-opt？」 | [gdb_runtime_baseline.txt](results/evidence/gdb_runtime_baseline.txt) & [gdb_runtime_uno.txt](results/evidence/gdb_runtime_uno.txt) | 活體 GDB 記憶體直接讀出 Baseline `0xcc (int3)`、Uno 前置 `-5B` 改寫為 `e8 10 90 bb ff`（`call kprobe_nop_tramp`）且原 `+0B` 指令 `e8 fb 00 00 00` 保持原樣。 |
| 「到底什麼情境下 Uno 端到端真的會反超 Baseline？」 | [nonemul_short_syscall_scaling.png](results/nonemul_short_syscall_scaling.png) | 不可模擬雙次陷阱指令（`0xc1`/`0xf6`/`0xf7`）上，Uno 每點快 ~200 ns（`1.61–1.87×`）：`getpid`（`-28.1%`）與 `read`（`-20.9%`～`-37.8%`）於 `N=1` 即絕對反超，`openat` 於 `N=5`（`N* ≈ 4.33`）交叉反超。 |
| 「Linux 已經有 `fentry` / tracepoint，為何還需要 Uno-kprobe？」 | [ebpf_hook_spectrum.png](results/ebpf_hook_spectrum.png) & [midfunc_vfs_observability.png](results/midfunc_vfs_observability.png) | `fentry` 僅限函式入口；Baseline 進入函式中段不可模擬點會暴漲至 `+469 ns`，Uno 將中段指令壓平至 `+236–238 ns`（距 `fentry` 僅 ~23 ns），並可在內聯函式 `open_last_lookups()` 精準區分 RCU fast-path / REF-walk / `-ENOENT`。 |
| 「單次掛點 ~300 ns 的成本到底花在哪？RingBuf 怎麼調校？」 | [ebpf_handler_attribution.png](results/ebpf_handler_attribution.png) & [midfunc_hist_and_ringbuf.png](results/midfunc_hist_and_ringbuf.png) | 純 `empty` 隔離出 Uno `+117 ns` vs. Baseline `+421 ns`（3.5×）；`BPF_RB_NO_WAKEUP` 將 RingBuf 跨 vCPU 喚醒開銷從 `+23.6 µs` 壓低逾 25× 至 `+822–954 ns`，緩衝區 `≥ 256 KB` 即 0% 掉包。 |
| 「多規則容器安全代理實際部署表現如何？」 | [runtime_security_tetragon.png](results/runtime_security_tetragon.png) | Mini-Tetragon 20 條中段規則（Uno `20/20 [OPTIMIZED]`）＋ `cgroup/connect4` 主動 `-EPERM` 攔截 port 9999，Benign 0 誤報、Attacker 6/6 全捕獲；全開 20 規則下 Uno 使 `read` 快 `-36.9%`、`openat` 全面領先。 |
| 「怎麼從硬體層面證明靜態成本來自 5-byte NOP？」 | [pmu_static_cost_diagnosis.png](results/pmu_static_cost_diagnosis.png) | Intel Icelake 硬體 vPMU（純 Ring-0）實測 Uno 多退休 `+25.8%–35.1%` 核心指令、L1-Icache misses 增 `+18.3%–45.5%`、iTLB misses 增至 `+40.0%`，支撐核心 Cycles `+9.3%–15.4%` 的微架構歸因。 |
