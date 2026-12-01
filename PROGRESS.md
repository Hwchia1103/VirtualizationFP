# VirtualFP 專題進度紀錄

- **最後更新時間**：2026-12-01 18:29 +08:00
- **工作區路徑**：`/home/chia/VirtualFP`（無額外 Git worktree）
- **目前階段**：**全部階段完成並通過驗收**
- **目前狀態**：**已完成交付**
- **下一步**：可依 [DEMO.md](file:///home/chia/VirtualFP/DEMO.md) 進行 3–5 分鐘現場展示，或依 [README.md](file:///home/chia/VirtualFP/README.md) 重跑任一階段。

## 最後執行指令與日誌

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
