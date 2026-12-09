# `src/pmu_diagnosis/` — eBPF + Intel 硬體 vPMU 靜態開銷微架構診斷

本模組以 eBPF 作為硬體效能監控（PMU）讀取介面，直接診斷 Uno-kprobe 在未掛探針時跨 7 種 syscall 平均慢 `+18.1%`（Mini-LEBench）的微架構根本原因——全程**不掛載任何 kprobe**，不干擾核心 `.text` 路徑。

## 檔案說明

- **`pmu_common.h`**：定義 6 組硬體 PMU 事件索引（`cycles`、`insns`、`branches`、`br_misses`、`l1i_misses`、`itlb_misses`）、過濾設定 `struct pmu_cfg` 與累計結構 `struct pmu_accum`。
- **`pmu_diag.bpf.c`** → `pmu_diag.bpf.o`
  - 建立 6 個 `BPF_MAP_TYPE_PERF_EVENT_ARRAY` 對應各硬體計數器。
  - 於 `SEC("raw_tp/sys_enter")` 依目標容器 `cgroup_id` 與 syscall 編號過濾，以 `bpf_perf_event_read_value()` 讀取起點快照；於 `SEC("raw_tp/sys_exit")` 再次讀取並累計純 Ring-0 核心執行期間的硬體計數差值。
- **`pmu_loader.c`** → `pmu_loader`
  - 以 `perf_event_open()`（設定 `exclude_user = 1, exclude_hv = 1` 鎖定純核心態執行）於各 CPU 開啟 6 組 Intel Icelake 硬體計數器並寫入 `PERF_EVENT_ARRAY`。
  - 實驗結束後計算並輸出每呼叫平均 `cycles`、`insns`、`IPC = insns/cycles`、`branches`、`br_misses`、`l1i_misses`、`itlb_misses` 至 JSON。

## 對應腳本與成果
- [scripts/run_secpmu_guest.sh](../../scripts/run_secpmu_guest.sh)、[scripts/run_secpmu_pipeline.sh](../../scripts/run_secpmu_pipeline.sh)
- [scripts/plot_secpmu.py](../../scripts/plot_secpmu.py)
