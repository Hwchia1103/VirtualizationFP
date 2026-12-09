# VirtualFP `src/` 原始碼模組總覽

本目錄依實驗目的與 eBPF 能力劃分為 5 個獨立功能模組，每個子目錄皆含專屬 `Makefile` 與 `README.md`：

| 子目錄 | 對應實驗階段 | 核心 eBPF 技術 | 主要功能 |
|---|---|---|---|
| [core_bench/](core_bench/README.md) | 基礎階段 3–4、控制組、多容器吞吐量、Mini-LEBench | `SEC("kprobe")` + `PERCPU_HASH` / `PERCPU_ARRAY` | 容器 cgroup v2 系統呼叫精準計數、7 種 syscall 基準壓測與多掛點附掛 |
| [hook_spectrum/](hook_spectrum/README.md) | 評測盲點 1–3（雙次陷阱、Hook 光譜、Handler 歸因） | `kprobe`、`kprobe.multi`、`fentry`、`tp`、`raw_tp`、`RINGBUF` | 不可模擬雙次 `#BP+#DB` 掛點擴展、8 種 eBPF Hook 橫向比較與 4 階 Handler 拆解 |
| [midfunc_observe/](midfunc_observe/README.md) | 函式中段深度觀測與 Mini-Opensnoop | 中段 `kprobe` + `kretprobe`、`fentry/fexit`、無鎖 `ARRAY`、`RINGBUF` | 解析中段 `struct filename`/`open_flags`、區分 RCU fast-path vs. 內聯 `open_last_lookups` REF-walk、核心內 `log2` 直方圖與 `BPF_RB_NO_WAKEUP` 掉包壓力測試 |
| [runtime_security/](runtime_security/README.md) | 容器執行期安全與主動管控 | 20 條中段安全 `kprobe`、`cgroup/connect4`、`cgroup_skb/egress`、`RINGBUF` | 跨 5 大安全域之 Mini-Tetragon 入侵偵測與 `cgroup_bpf` 網路連線主動 `-EPERM` 阻斷 |
| [pmu_diagnosis/](pmu_diagnosis/README.md) | Uno 靜態成本微架構診斷 | `raw_tp/sys_enter` + `sys_exit`、`PERF_EVENT_ARRAY` + `bpf_perf_event_read_value()` | 透過 Intel Icelake 硬體 vPMU 量測 Ring-0 退休指令數（5B NOP）、L1-Icache/iTLB misses 與 IPC |

## 統一編譯指令

於 Ubuntu 24.04 環境（或 `uno-kprobe:latest` 安裝 `libbpf-dev` 後）執行：

```bash
# 編譯全部 5 個模組
make -C /work/src all

# 或單獨編譯單一模組（例如 runtime_security）
make -C /work/src runtime_security
```
