# `src/runtime_security/` — 容器執行期安全代理（Mini-Tetragon 20 規則 ＋ `cgroup_bpf` 主動阻斷）

本模組建構一個精簡版容器執行期安全代理（類似 Tetragon / Falco），同時掛載橫跨 **5 大安全域（`FILE_OPEN`、`FILE_IO`、`EXECVE`、`PRIVILEGE`、`ESCAPE`）** 的 **20 條函式中段探針**，並結合核心已啟用的 `CONFIG_CGROUP_BPF=y` 實作容器級網路連線主動阻斷與封包稽核。

## 檔案說明

- **`sec_common.h`**：定義每容器安全策略 `struct sec_policy`、統計結構 `struct cgroup_sec_stats` 與 128-byte 安全告警事件 `struct sec_alert`。
- **`runtime_sec.bpf.c`** → `runtime_sec.bpf.o`
  - **被動偵測與核心內過濾（20 條中段 kprobe 共用 5 支程式）**：
    - `sec_open_inspect`：於 `do_filp_open` 中段讀取檔名，僅命中 `/etc/shadow`、`/etc/passwd` 或 `/bench/secret*` 時才送出 RingBuf 告警，正常開檔靜默放行。
    - `sec_silent_filter`：掛載於高頻 `openat`/`read`/`write` 等不可模擬中段規則，於核心內依 cgroup 過濾並計數（無告警雜訊）。
    - `sec_alert_exec`（`bprm_execve`）、`sec_alert_priv`（`commit_creds`）、`sec_alert_escape`（`path_mount` / `ksys_unshare` / `ptrace_attach`）：即時上報異常行為告警。
  - **主動阻斷與網路稽核（`CONFIG_CGROUP_BPF=y`）**：
    - `cg_connect4_policy`（`SEC("cgroup/connect4")`）：依容器 cgroup 策略比對目的埠，命中黑名單埠（如 `9999`）時直接回傳 `0`（`-EPERM`）主動攔截連線並送出 `BLOCKED` 告警。
    - `cg_skb_egress`（`SEC("cgroup_skb/egress")`）：以 `bpf_skb_cgroup_id(skb)` 統計每容器 egress 封包與位元組數。
- **`sec_loader.c`** → `sec_loader`
  - 支援動態載入 0–20 條中段規則（`--rule <kind:sym+off>`）、`--cgroup-net` 附掛容器 cgroup v2 目錄 fd 啟用主動連線封鎖（`--pid label:pid:block_port`）、彙整規則 `[OPTIMIZED]` 數量與消費 RingBuf 告警事件。
- **`sec_attacker.c`** → `sec_attacker`（靜態連結）
  - 雙模式測試工具：`benign`（正常檔案存取與連線）與 `attack`（依序觸發 `/etc/shadow`、`/bench/secret_key`、`execve(/bin/true)`、`mount`、`unshare` 與測試 port `8888` 放行／`9999` 主動阻斷）。

## 對應腳本與成果
- [scripts/find_security_sites.py](../../scripts/find_security_sites.py)
- [scripts/run_secpmu_guest.sh](../../scripts/run_secpmu_guest.sh)、[scripts/run_secpmu_pipeline.sh](../../scripts/run_secpmu_pipeline.sh)
- [scripts/plot_secpmu.py](../../scripts/plot_secpmu.py)
