# `src/hook_spectrum/` — 不可模擬雙次陷阱、完整 eBPF Hook 光譜與 Handler 歸因

本模組用於補齊單點 `callq` 實驗的三項評測盲點：
1. **極短 Syscall ＋ 不可模擬（雙次 `#BP + #DB`）多探針擴展**：在 `getpid`、`read`、`openat` 上掛載不可 boost 且不可模擬指令（`0xc1`/`0xf6`/`0xf7`），實測 Uno 的絕對延遲反超交叉點。
2. **完整 eBPF Hook 效能光譜**：以完全相同的容器 cgroup v2 計數邏輯，並排比較 `raw_tp`、`tp`、`fentry`、`kprobe+0 [FTRACE]`、`kprobe.multi (fprobe)`、中段 `callq` 與中段不可模擬 `kprobe`。
3. **漸進式 Handler 開銷歸因**：依序比較 `empty` → `array` → `cgroup_hash` → `ringbuf` 四階邏輯，將純探針觸發成本與 eBPF 業務開銷徹底拆開。

## 檔案說明

- **`spectrum_common.h`**：核心與使用者空間共用的 `struct trace_event` 定義。
- **`ebpf_spectrum.bpf.c`** → `ebpf_spectrum.bpf.o`
  - 內含 8 支獨立 eBPF 程式：`prog_kprobe_empty`、`prog_kprobe_array`、`prog_kprobe_cgroup_hash`、`prog_kprobe_ringbuf`、`prog_tp_openat`、`prog_raw_tp_openat`、`prog_fentry_open`、`prog_kprobe_multi`。
  - 使用 `BPF_MAP_TYPE_PERCPU_HASH`、`BPF_MAP_TYPE_PERCPU_ARRAY` 與 4 MiB `BPF_MAP_TYPE_RINGBUF`。
- **`spectrum_loader.c`** → `spectrum_loader`
  - 透過 `--mode` 搭配 `bpf_program__set_autoload()` 僅驗證並載入指定模式，支援 `--probe` 多點附掛、`--fentry-sym` 動態指定 BTF 目標函式，以及 RingBuf 消費與 JSON 報告輸出。

## 對應腳本與成果
- [scripts/find_nonemul_sites.py](../../scripts/find_nonemul_sites.py)
- [scripts/run_blindspot_guest.sh](../../scripts/run_blindspot_guest.sh)、[scripts/run_blindspot_pipeline.sh](../../scripts/run_blindspot_pipeline.sh)
- [scripts/plot_blindspots.py](../../scripts/plot_blindspots.py)
