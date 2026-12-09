# `src/midfunc_observe/` — 函式中段 VFS 深度觀測、核心內直方圖與 Mini-Opensnoop RingBuf

本模組展示 Uno-kprobe 無法被 `fentry`/`fexit` 或靜態 tracepoint 取代的獨特定位：**在不中斷核心執行的前提下，於函式中段（含編譯器內聯函式內部）讀取 `pt_regs` 與核心結構，追蹤 VFS 內部執行路徑並直接在核心內統計容器別延遲直方圖與串流事件**。

## 檔案說明

- **`midfunc_common.h`**：共用資料結構，定義 24-bucket `log2` 延遲直方圖結構 `struct container_obs`、128-byte Mini-Opensnoop 事件 `struct open_event` 及 RingBuf 傳遞模式（`none` / `batched` / `wakeup`）。
- **`midfunc_observe.bpf.c`** → `midfunc_observe.bpf.o`
  - **模式 1（`midfunc`）**：
    - `on_rcu_fast`：掛於 `do_filp_open` 第一次 `call path_openat`，透過 `PT_REGS_PARM1`（`&nd` + `0xc8`）與 `PT_REGS_PARM2`（`struct open_flags *`）解析開檔檔名與 flags，並記錄起點時間戳。
    - `on_ref_fallback`：掛於內聯 `open_last_lookups()` 內之 `path_openat -> call try_to_unlazy`，精準辨識中途 RCU→REF-walk 退化。
    - `on_estale_retry` 與 `on_open_ret`（`kretprobe/do_filp_open`）：檢查 `IS_ERR` 錯誤碼（如 `-ENOENT`）、更新每容器 24-bucket `log2` 直方圖，並可選透過 `BPF_MAP_TYPE_RINGBUF` 以 `BPF_RB_NO_WAKEUP` 或預設喚醒串流事件。
    - 採用無鎖 `BPF_MAP_TYPE_ARRAY`（`pid & 4095`）儲存 in-flight 狀態，避免 `#BP` 中斷上下文觸發 `htab` lockdep 鎖衝突。
  - **模式 2（`fentry_fexit`）**：同結構之 `fentry/do_filp_open` + `fexit/do_filp_open` 核心內直方圖對照組（無法區分 RCU 與 REF 內部路徑）。
- **`midfunc_loader.c`** → `midfunc_loader`
  - 支援動態調整 RingBuf 容量（`--rb-kb 16..4096`）、消費模式（`--rb-mode none|batched|wakeup`）與批次輪詢週期（`--poll-ms`），彙總跨 CPU 直方圖並反推 `kernel_hist_p50_ns` / `p95_ns`、drop rate 與解碼後事件樣本。
- **`open_workload.c`** → `open_workload`（靜態連結）
  - 容器內三種 VFS 路徑工作負載產生器：`rcu`（既存在檔 `O_RDONLY`）、`create`（`O_CREAT|O_RDWR` + `unlink` 觸發 REF-walk）、`enoent`（不存在檔觸發 `-ENOENT`）與 `ref`（`/proc/self/comm`）。

## 對應腳本與成果
- [scripts/find_midfunc_sites.py](../../scripts/find_midfunc_sites.py)
- [scripts/run_midfunc_guest.sh](../../scripts/run_midfunc_guest.sh)、[scripts/run_midfunc_pipeline.sh](../../scripts/run_midfunc_pipeline.sh)
- [scripts/plot_midfunc.py](../../scripts/plot_midfunc.py)
