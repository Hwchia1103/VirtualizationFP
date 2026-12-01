# 以 eBPF 比較 Kprobe 與 Uno-kprobe 容器系統呼叫追蹤成本

本專案在 x86-64 QEMU/KVM 環境下，對原版 Linux Kprobe 與 USENIX ATC '24 Uno-kprobe（`CONFIG_KPROBES_NOP_OPT`）進行完整實作、機制驗證與端到端容器追蹤成本量測。

- 實驗規格與選定依據：[spec.md](spec.md)
- 完整環境、掛點證據與數據結論：[results/environment_and_conclusion.md](results/environment_and_conclusion.md)
- 3–5 分鐘現場 Demo 流程：[DEMO.md](DEMO.md)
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
   - 兩者追蹤增量差（p50 `131.0 ns`、p95 `462.5 ns`）方向上顯示 Uno 追蹤增量較低，但小於輪次間變異（IQR `472.5–2,030.1 ns`）。

---

## 目錄結構

- `atc24-uno-kprobe/`：作者原始 repo（commit `c026cf9ae`，**完全未修改**）
- `Dockerfile.uno-build`：低記憶體 `Release` 版外層建置映像定義（取代 32 GB RAM 需求之 `RelWithDebInfo`，編譯完整 `X86KprobeOpt` pass 與 Linux `LLVM=1` 所需工具）
- `Dockerfile.bench`、`Dockerfile.guest`、`Dockerfile.plot`：容器 benchmark、共用 guest rootfs 與繪圖環境映像
- `src/`：`syscall_bench.c`、`syscall_trace.bpf.c`、`trace_loader.c`、`Makefile`
- `scripts/`：`build_kernels.sh`、`run_microbench.sh`、`verify_probe.sh`、`verify_probe_runtime.sh`、`build_guest_rootfs.sh`、`run_guest.sh`、`run_experiment.sh`、`run_all_experiments.sh`、`plot.py`
- `build/baseline/` 與 `build/uno/`：各自保留 `bzImage`、`vmlinux`、`.config`、`kprobe_example.ko` 與 `toolchain_info.txt`
- `guest/`：共用 `rootfs.ext4` 與離線 `virtualfp-bench.tar`
- `results/`：原始 CSV（`raw/`）、每輪摘要（`latency_rounds.csv`、`latency_summary.json`、`container_counts.json`、`microbench_summary.json`）、圖表（`container_counts.png`、`syscall_latency.png`）、證據（`evidence/`）與結論（`environment_and_conclusion.md`）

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

`[主機]`（編譯 `src/{syscall_bench,syscall_trace.bpf.o,trace_loader}`，建置 `virtualfp-bench:latest`、共用 `guest/rootfs.ext4` 與 `virtualfp-plot:latest`）：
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

`[主機]`（產出 `results/container_counts.png`、`results/syscall_latency.png` 與 `results/latency_summary.json`）：
```bash
docker run --rm -u $(id -u):$(id -g) -v ~/VirtualFP:/work virtualfp-plot:latest \
  python3 /work/scripts/plot.py --results-dir /work/results
```
