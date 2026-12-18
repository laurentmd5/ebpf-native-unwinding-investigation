# Benchmark — OpenTelemetry eBPF Profiler vs Pyroscope (`py-spy`) on 1 vCPU

> 🇫🇷 [Version française disponible ici](./2026-12-18-ebpf-vs-pyspy-1vcpu.md)  
> **Technical Focus**: *Observability Engineering for Resource-Constrained Environments*  
> **OTel Profiles Signal Status**: Experimental / Alpha (`--feature-gates=+service.profilesSupport`). All results below reflect the exact pinned versions and host conditions documented here.

---

## 1. Executive Summary

On a real Python + ONNX Runtime biometric inference workload (`ai-inference-bench`, capped at **1.0 vCPU / 1,536 MiB**, 5 interleaved rounds, `1,810 / 1,810` **`HTTP 200`** requests, `0.00%` error rate):

* **`otelcol-ebpf-profiler` Collector Cost (20 Hz)**: **`0.034 vCPU`** median and **`64.3 MiB`** anonymous memory (`165.3 MiB` `memory.current`) under load (~0.56% of the 6-vCPU host). No significant overhead is observed on idle application CPU compared to baseline (`0.0079` vs `0.0076 vCPU`).
* **`py-spy` Cost (10 Hz)**: idle CPU inside the application container rises from `0.0076` to **`0.0381 vCPU`** (5× baseline, charged inside the application's CPU quota).
* **Apparent Flamegraph CPU Coverage Ratio vs Cgroup CPU (`SelectMergeStacktraces`)**:
  * **`py-spy` (10 Hz)**: **`98.5%`** median (`[85.1% .. 101.4%]`), with a stable breakdown (`Session.run` ≈ `86.0%` of self time).
  * **`otelcol-ebpf-profiler` (20 Hz)**: **`16.8%`** median (`[9.8% .. 19.1%]`), with higher run-to-run variability (`Session.run` ranging from `23.0%` to `46.0%`).

**Conclusion**: `otelcol-ebpf-profiler` is operationally attractive for low-cost host-level observability (`0.034 vCPU`), but its Pyroscope flamegraph restitution (`SelectMergeStacktraces` = `16.8%`) remains partial on this AI workload. Deep-dive investigation (Section 6) shows that **CPU samples are not dropped at collection time** (`SelectMergeProfile` retains **`92.6%`** of cgroup CPU on `S2_run1`), but **`46.30 s`** (`318` samples) land inside a `240,884`-byte `.eh_frame` gap in `onnxruntime 1.32.0` MLAS assembly kernels (`stack_depth = 1`, no named frames), which excludes them from `SelectMergeStacktraces`. See the full reproducible upstream dossier: [2026-12-18-upstream-onnxruntime-mlas-cfi.en.md](./2026-12-18-upstream-onnxruntime-mlas-cfi.en.md).

---

## 2. Exact Environment & Versions (Reproducibility)

| Item | Measured Value |
| :--- | :--- |
| Interleaved Campaign (5 rounds) | `results/20261218T202648Z` (2026-12-18 20:26Z $\rightarrow$ 21:40Z) |
| OS / Linux Kernel / Virtualization | `Ubuntu 24.04.5 LTS` / `6.8.0-147-generic` / `kvm` (6-vCPU host) |
| Cgroup / BTF | `cgroup2fs` / `/sys/kernel/btf/vmlinux` (5.9 MB) |
| Kernel Sysctls | `perf_event_paranoid=4`, `unprivileged_bpf_disabled=2` |
| Target Container (`ai-inference-bench`) | `1.0 vCPU` (`cpu.max = 100000 100000`), `1,536 MiB`, `ORT_NUM_THREADS=1`, `AI_INFERENCE_WORKERS=1` |
| Application Image + ID | `ai-inference:bench` (`sha256:60e7e6d605e545ea3fcd47b3672fddcc8208e6b28739d5dc4347a79893ba7b90`) |
| Application Runtime | `Python 3.11.18`, `onnxruntime 1.32.0`, `insightface 2.1` (`SCRFD` + `ArcFace`) |
| OTel eBPF Profiler Image + Digest | `ghcr.io/open-telemetry/opentelemetry-collector-releases/opentelemetry-collector-ebpf-profiler:0.167.0@sha256:03ac5a8e7efb99236b110e52327d5c3c43b789f3e67d7505fb7c0c68f15bc7d1` |
| Local Pyroscope Backend (`pyroscope_bench`) | `grafana/pyroscope@sha256:ffa320ec820b7d0b3c4f043d50c322172a7efad3c66a2eb3e2b3d18b9f58ecbd` (port `4040`) |
| Load Generator (`k6_bench`) | `grafana/k6:0.55.0` (separate container, isolated `1.0 vCPU` quota, `constant-arrival-rate` = `1 req/s`) |
| Workload Fixture | `test-face-189kb.jpg` (189 KB, full pipeline Decode $\rightarrow$ SCRFD $\rightarrow$ ArcFace $\rightarrow$ Qdrant $\rightarrow$ `HTTP 200`) |
| Shared App Conditions | `OTEL_ENABLED=true` identical across S0, S1, S2; hard assertions verifying actual `py-spy` and `otel_ebpf_bench` status |
| Interleaved Round Order | `(S0 S1 S2)`, `(S1 S2 S0)`, `(S2 S0 S1)`, `(S0 S2 S1)`, `(S1 S0 S2)` |

---

## 3. Preliminary ELF Inspection (`inspect_elf.py`)

| Binary (`ai-inference:bench`) | Size | `.eh_frame` | `.symtab` | `.dynsym` | `GNU Build ID` |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `/usr/local/bin/python3.11` | 0.01 MB | Yes | Absent (`stripped`) | Yes | `76f161ca2471116c3f7a6a0e0b484d881e7702fd` |
| `libonnxruntime.so.1.32.0` | 33.21 MB | Yes (2.04 MB) | Absent (`stripped`) | Yes (12.7 KB) | `24b020772edfb83932830b45372818cad4ec179e` |
| `onnxruntime_pybind11_state...so` | 34.92 MB | Yes (2.20 MB) | Absent (`stripped`) | Yes (18.0 KB) | `eaa6189d5b71bd0dc3c7c8cbbf2b50691a31c4f6` |

*(Preliminary indicator only: `.eh_frame` enables native unwinding without frame pointers, while the absence of `.symtab` / `.debug_info` limits local C++ symbolication.)*

---

## 4. Quantitative Results (Median across `n = 5` Interleaved Runs)

> **Exact cgroup v2 metric definitions:**
> * **Average CPU (`vCPU`)**: `Δusage_usec / (wall_sec × 10⁶)`.
> * **Throttling (%)**: `Δnr_throttled / Δnr_periods × 100`; **throttled time (ms)**: `Δthrottled_usec / 1000`.
> * **Memory**: `memory.current` (total cgroup accounting, including file cache) and `memory.stat[anon]` (anonymous memory) — **not equated to process `VmRSS`**.

### 4.1 Phase A — Idle (60 s, 0 req/s)

| Scenario | `ai-inference-bench` CPU (vCPU) | `otel_ebpf_bench` CPU (vCPU) | App `mem_current` / `anon` (MiB) | Collector `mem_current` / `anon` (MiB) | `system.slice` (vCPU / thr) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **S0 — Baseline** | `0.0076` `[0.0067..0.0125]` | — | `592.5` / `558.4` | — | `1.011` / `0.00%` |
| **S1 — `py-spy` (10 Hz)** | **`0.0381`** `[0.0308..0.0447]` | — | `593.7` / `559.4` | — | `1.184` / `0.00%` |
| **S2 — OTel eBPF (20 Hz)** | `0.0079` `[0.0070..0.0095]` | **`0.0340`** `[0.0272..0.0449]` | `590.5` / `557.1` | `156.2` / **`56.4`** | `1.085` / `0.00%` |

### 4.2 Phase B — Sustained Load (120 s @ 1 req/s, 100% `HTTP 200`)

| Scenario | App CPU (vCPU) | Collector CPU (vCPU) | App Throttling (`nr_throttled/nr_periods` · ms) | P50 (ms) | P95 (ms) | P99 (ms) | `system.slice` (vCPU) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **S0 — Baseline** | `0.5518` `[0.529..0.614]` | — | `20.26%` · `2,759 ms` | `528.6` | `884.4` | `1,374.5` | `1.762` (`0.00%` thr) |
| **S1 — `py-spy` (10 Hz)** | `0.5614` `[0.538..0.641]` | — | `32.89%` · `2,864 ms` | `530.0` | `842.7` | `1,076.8` | `1.661` (`0.00%` thr) |
| **S2 — OTel eBPF (20 Hz)** | `0.5160` `[0.502..0.547]` | **`0.0337`** `[0.027..0.037]` | `15.39%` · `743 ms` | `500.7` | `733.5` | `886.3` | `1.643` (`0.00%` thr) |

* **Interpretation caveat**: the lower observed application CPU in S2 (`0.5160` vs `0.5518 vCPU`) and the throttling differences (`20.26%` / `32.89%` / `15.39%`) do not prove that eBPF reduces CPU usage nor that the profiler alone explains throttling differences, given residual shared-host variance (`system.slice` ranging from `1.55` to `2.17 vCPU`, plus one isolated >3 s tail spike in `S0_run3` and `S1_run4`).

---

## 5. Profile Quality & Apparent Coverage in Pyroscope (`SelectMergeStacktraces`, Per Run)

### 5.1 S1 (`py-spy` 10 Hz) vs S2 (`otelcol-ebpf-profiler` 20 Hz)

| Run | S1: Flamegraph / Cgroup CPU (`Apparent Ratio`) | S1: `Session.run` (`self`) | S2: Flamegraph / Cgroup CPU (`Apparent Ratio`) | S2: `Session.run` (`self`) |
| :--- | :--- | :--- | :--- | :--- |
| Run 1 | `65.60 s / 65.73 s` (**99.8%**) | `85.8%` | `9.90 s / 61.84 s` (**16.0%**) | `27.8%` |
| Run 2 | `66.40 s / 68.92 s` (**96.3%**) | `86.6%` | `10.70 s / 63.81 s` (**16.8%**) | `28.5%` |
| Run 3 | `69.90 s / 70.95 s` (**98.5%**) | `86.0%` | `6.20 s / 63.08 s` (**9.8%**) | `46.0%` |
| Run 4 | `80.20 s / 79.09 s` (**101.4%**) | `86.7%` | `12.25 s / 64.08 s` (**19.1%**) | `31.0%` |
| Run 5 | `56.50 s / 66.37 s` (**85.1%**) | `89.6%` | `11.95 s / 67.68 s` (**17.7%**) | `23.0%` |
| **Median** | **`98.5%`** | **`86.0%`** | **`16.8%`** | **`28.5%`** |

### 5.2 Exact Collector `:8888/metrics` Deltas (S2, Host-Wide)

| Phase (median of 5 runs) | `sent_profile_samples` | `bpf_native_frames` | `bpf_python_frames` | `stack_delta_invalid` | `wrong_text_section` | `empty_stack` |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Idle (60 s)** | `1,176` | `14,713` | `3,088` | `299` | `242` | `11` |
| **Load (120 s)** | `3,527` | `36,362` | `8,560` | `1,416` | `497` | `19` |

* **Metric caveats**: these counters are **host-wide** (`--pid=host`), not isolated to `ai-inference-bench`. `stack_delta_invalid` and `wrong_text_section` are unwinding diagnostic counters, **not** direct dropped-sample counts. No perf ringbuffer drop counter is exposed on `:8888/metrics` in `v0.167.0` (ringbuffer sample loss is **non-measurable**).

---

## 6. Deep-Dive Investigation: Why the eBPF Flamegraph Reflects Only `16.0%`–`16.8%` of Cgroup CPU (`S2_run1` Case Study)

> Full reproducible upstream technical dossier: [2026-12-18-upstream-onnxruntime-mlas-cfi.en.md](./2026-12-18-upstream-onnxruntime-mlas-cfi.en.md).

### 6.1 Raw `pprof` (`SelectMergeProfile`) Retains `92.6%` of Cgroup CPU

On `S2_run1` (`2026-12-18T20:37:18Z` $\rightarrow$ `20:39:21Z`), comparing cgroup accounting with both Pyroscope query endpoints shows that **CPU samples are present in the stored raw `pprof`**:

| Measurement Source (`S2_run1`) | Reported CPU | Ratio vs Cgroup | Breakdown |
| :--- | :---: | :---: | :--- |
| Cgroup v2 `ai-inference-bench` (`cpu.stat`) | `61.84 s` | `100.0%` | Kernel reference |
| Pyroscope `SelectMergeProfile` (raw `pprof`) | **`57.25 s`** | **`92.6%`** | `164` named samples (`9.90 s`) + `339` unnamed samples (`47.35 s`: `46.30 s` in `onnxruntime_pybind11_state...so`, `1.05 s` in `cv2.abi3.so`) |
| Pyroscope `SelectMergeStacktraces` (flamegraph) | **`9.90 s`** | **`16.0%`** | Exact match with the `164` samples containing at least one named frame (`17.3%` of raw `pprof`) |

All `339 / 339` unnamed samples carry a valid PC inside executable segment `PT_LOAD[1]`, a valid ELF `Mapping`, and an exact `GNU Build ID` (`eaa6189d5b71bd0dc3c7c8cbbf2b50691a31c4f6` for ONNX Runtime), but `lines = []` (`.symtab` is absent) and `stack_depth = 1`.

### 6.2 Exact FDE / Stack-Depth Separation (Independent GNU `readelf` Verification)

Cross-referencing all **351 samples** whose leaf PC belongs to `onnxruntime_pybind11_state.cpython-311-x86_64-linux-gnu.so` (`SHA-256: f31fb5f25aea85032805e0722c07a41443a23c8b612c7238dbea3cf67e9042ba`) against all **`44,186` FDEs** independently extracted by `readelf --wide --debug-dump=frames-interp` (`[pc_start, pc_end)`):

| ONNX Sample Status (`S2_run1`) | FDE Coverage (`readelf`) | Samples | CPU Weight | Stack Depth (`stack_depth`) |
| :--- | :---: | :---: | :---: | :---: |
| **`UNNAMED`** | **`NO_FDE`** | **318** | **`46.300 s`** | **`min = 1, max = 1`** *(100% depth 1)* |
| **`UNNAMED`** | `FDE` | **0** | `0.000 s` | — |
| **`NAMED`** | **`FDE`** | **33** | **`2.700 s`** | **`min = 35, max = 43`** *(unwound up to `Session.run`)* |
| **`NAMED`** | `NO_FDE` | **0** | `0.000 s` | — |

### 6.3 Binary Origin: MLAS `.eh_frame` Gap (`[0x19027fc, 0x193d4f0)`) in `onnxruntime 1.32.0`

* **`.eh_frame` gap independently confirmed by GNU `readelf`**: **`0` FDEs** between `0x1902480..0x19027fc` and `0x193d4f0..0x193d4f5` — a contiguous **`240,884`-byte** region without CFI coverage.
* **Breakdown of the `318` samples (`46.300 s`) inside this gap**:
  * **`MlasConvNchwcFloatKernelFma3`** (`0x191eff0..0x1920480`, structurally matched via prologue, stack offsets, `BiasFilter` `sub rsi, -128`, and 8-channel FMA3 loop to `SconvKernelFma3.S:72–96, 243` & `SconvKernelCommon.h:32–425` in `microsoft/onnxruntime@v1.32.0`): **`222` samples, `37.000 s` (`79.9%`)**.
  * **`MlasConvNchwcFloatSingleFma3*` helpers** (`0x1920481..0x1920900`): **`36` samples, `4.300 s` (`9.3%`)** — **`41.300 s` (`89.2%`)** combined in the NCHWC convolution kernel and its helpers.
  * **Other MLAS regions in the same gap** (`0x1909xxx–0x190axxx`, `0x1920900..0x1920fff`, `MlasGemmFloatKernelFma3`, `MlasConvNchwFloatKernelFma3`): **`60` samples, `5.000 s` (`10.8%`)**.
* **MLAS source audit (`microsoft/onnxruntime@v1.32.0`)**: across all **`57`** `.S`/`.s`/`.h` files in `onnxruntime/core/mlas/lib/x86_64/` (`27` declaring `FUNCTION_ENTRY`), **`0 / 57`** contain `.cfi_*` directives. Prologues push 5–7 callee-saved registers and reuse `rbp` as a general-purpose register.

### 6.4 `go.opentelemetry.io/ebpf-profiler@v0.0.202649` Behavior (`STACK_DELTA_INVALID` Policy)

* **Direct execution of `elfunwindinfo.Extract()` (`v0.0.202649`) on our `.so`**: extracts `40,190` `BasicBlock`s (`321,578` deltas, `MinimumGap = 15`).
  * `0x0917aa4` (positive control) $\rightarrow$ `BasicBlock [0x917a20..0x917b74)` found (`CFA = rsp + 8`).
  * `0x191f185`, `0x1920481`, `0x191e710`, `0x191cbc0` $\rightarrow$ `nil`, bounded by `prev = [0x1902480..0x19027fc)` and `next = [0x193d4f0..0x193d86c)` (`gap = 240,884 > MinimumGap`).
* **Upstream source mechanism (`v0.0.202649`)**:
  * `processmanager/execinfomanager/manager.go:495–499` intentionally inserts `sdtypes.UnwindInfoInvalid` (`STACK_DELTA_INVALID`) whenever a gap exceeds `MinimumGap` (`15` bytes), and propagates it via `FallbackInfo` across delta-free pages (`manager.go:439–453`).
  * `support/ebpf/native_stack_trace.h:120–158` (`get_stack_delta`) reads `desc->fallbackInfo`, matches `STACK_DELTA_INVALID`, sets `metricID_UnwindNativeErrStackDeltaInvalid`, and returns `ERR_NATIVE_STACK_DELTA_INVALID`, halting unwinding after the current leaf frame (`native_stack_trace.ebpf.c:183–186`).
  * This behavior is **intentional and conservative**: the profiler refuses to unwind with potentially incorrect stack rules in an uncovered code region.

### 6.5 Epistemological Separation of Evidence

* **Proven on `S2_run1`**: (1) `SelectMergeProfile` contains `57.25 s` (`92.6%` of cgroup CPU) vs `9.90 s` in `SelectMergeStacktraces`; (2) `318 / 318` `UNNAMED` ONNX samples (`46.300 s`) fall outside FDE coverage and have `depth = 1`, while `33 / 33` `NAMED` samples (`2.700 s`) are FDE-covered and have `depth = 35..43`; (3) `89.2%` of the unwound-truncated weight is concentrated in `MlasConvNchwcFloatKernelFma3` and its helpers.
* **Strongly supported by exact source code (`v0.0.202649` & `v1.32.0`)**: `elfunwindinfo.Extract()` yields no `BasicBlock` in this gap, `loadDeltas()` inserts `STACK_DELTA_INVALID` and propagates it via `FallbackInfo`, and `get_stack_delta()` terminates unwinding on `STACK_DELTA_INVALID`.
* **Not yet directly proven at runtime**: (1) direct inspection of live kernel BPF maps during execution; (2) per-sample attribution of the `318` samples to the `+1,390` host-wide `bpf_native_errors_stack_delta_invalid` counter increments; (3) generalization to other ONNX Runtime versions or architectures.

---

## 7. Limitations & Next Steps

1. **Coverage scope**: profiling all host containers and kernel space is an **architectural capability** of host-level eBPF profiling; this benchmark only audited `ai-inference-bench` quantitatively.
2. **ELF cold-start cost**: initial `.eh_frame` parsing across the host (~802 binaries, ~54.8 MB of stack deltas) consumes ~30 s CPU at startup before steady state (isolated via `OTEL_SETTLE_SECONDS=35`).
3. **Upstream follow-up**: this is not presented as a confirmed bug in OpenTelemetry eBPF Profiler, but as an **unwinding coverage limitation caused by missing `.eh_frame` CFI metadata in `onnxruntime 1.32.0` x86_64 MLAS assembly kernels**, compounded by `SelectMergeStacktraces` excluding frames without a resolved `Function.Name`. The reproducible dossier ([2026-12-18-upstream-onnxruntime-mlas-cfi.en.md](./2026-12-18-upstream-onnxruntime-mlas-cfi.en.md)) provides all artifacts needed for a documented upstream discussion with OpenTelemetry and/or ONNX Runtime maintainers.
