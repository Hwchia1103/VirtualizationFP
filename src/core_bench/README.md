# `src/core_bench/` — 基礎容器追蹤計數與 Syscall 基準模組

本模組負責專案的核心基礎實驗：容器 cgroup v2 系統呼叫精準歸戶驗證（階段 3）、端到端單點／多點追蹤延遲（階段 4、`baseline-clang16` 控制組、`callq` 多探針）、多容器併發吞吐量，以及 7 種 syscall 之 Mini-LEBench 未掛探針靜態開銷量測。

## 檔案說明

- **`syscall_trace.bpf.c`** → `syscall_trace.bpf.o`
  - 單一極簡 `SEC("kprobe")` 程式 `trace_target()`，刻意壓低 handler 固定開銷以凸顯探針底層觸發成本。
  - 透過 `bpf_get_current_cgroup_id()` 查詢預先註冊於 `BPF_MAP_TYPE_PERCPU_HASH`（`cgroup_counts`）的容器 ID 並遞增，同時於 `BPF_MAP_TYPE_PERCPU_ARRAY`（`global_stats`）累計全系統與目標容器總命中數。
- **`trace_loader.c`** → `trace_loader`
  - Userspace libbpf 載入器，由 `/proc/<pid>/cgroup` 解析 cgroup v2 路徑並以 `name_to_handle_at()` 取得 cgroup ID。
  - 支援單點（`--symbol` / `--offset`）與多點（可重複 `--probe <sym+off>`，上限 16 點）附掛；附掛後等待 `kprobe_optimizer` 完成優化再清零 per-CPU map，停止後讀取 `/sys/kernel/debug/kprobes/list` 確認 `[OPTIMIZED]` 狀態並輸出 JSON。
- **`syscall_bench.c`** → `syscall_bench`（靜態連結，打包進 `virtualfp-bench:latest`）
  - 容器內系統呼叫壓測程式，支援 7 種 syscall：`openat`、`statx`、`eventfd2`、`getpid`、`read`（`pread`）、`write`（`pwrite`）、`mmap_munmap`。
  - 內建 CPU pinning、暖機、預開輸出檔與 `access()` / `mkdir()` 同步機制，避免暖機與結束階段汙染 eBPF 計數。

## 對應腳本
- [scripts/build_guest_rootfs.sh](../../scripts/build_guest_rootfs.sh)
- [scripts/run_experiment.sh](../../scripts/run_experiment.sh)
- [scripts/run_extended_guest.sh](../../scripts/run_extended_guest.sh)
