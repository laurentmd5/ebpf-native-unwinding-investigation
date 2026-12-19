# eBPF Native Stack Unwinding Investigation

> **Reproducible investigation of native stack unwinding coverage in OpenTelemetry eBPF Profiler (`v0.167.0` / `v0.0.202649`), using ONNX Runtime (`1.32.0`) MLAS x86_64 assembly kernels.**

This repository documents a controlled profiling study on a 1 vCPU Linux x86_64 Python + ONNX Runtime inference container, followed by a binary-level ELF/DWARF/assembly root-cause investigation explaining why a Pyroscope flamegraph (`SelectMergeStacktraces`) displayed only `16.0%`–`16.8%` of container cgroup CPU while the raw `pprof` (`SelectMergeProfile`) retained `92.6%`.

### Upstream References Filed
* **ONNX Runtime** (missing `.cfi_*` directives in MLAS x86_64 assembly): [microsoft/onnxruntime#34707](https://github.com/microsoft/onnxruntime/issues/34707) · Draft PR (`Sconv` x86_64 CFI): [microsoft/onnxruntime#34708](https://github.com/microsoft/onnxruntime/pull/34708)
* **OpenTelemetry eBPF Profiler** (diagnostic visibility for large `.eh_frame` gaps): [open-telemetry/opentelemetry-ebpf-profiler#2256](https://github.com/open-telemetry/opentelemetry-ebpf-profiler/issues/2256)

---

## Key Findings (`S2_run1`, 120 s Sustained Load)

| Source / Subset | Samples | CPU Total | Share | Stack Depth (`stack_depth`) |
| :--- | :---: | :---: | :---: | :---: |
| Container cgroup v2 (`cpu.stat`) | — | `61.84 s` | `100.0%` | — |
| Pyroscope `SelectMergeProfile` (raw `pprof`) | `503` | **`57.25 s`** | **`92.6%`** | Mixed |
| Pyroscope `SelectMergeStacktraces` (flamegraph) | `164` | **`9.90 s`** | **`16.0%`** | Named frames present |
| ONNX leaf samples (`UNNAMED` & `NO_FDE` via GNU `readelf`) | **`318`** | **`46.300 s`** | `80.9%` of raw `pprof` | **`min = 1, max = 1`** |
| ONNX leaf samples (`NAMED` & `FDE` via GNU `readelf`) | **`33`** | **`2.700 s`** | `4.7%` of raw `pprof` | **`min = 35, max = 43`** |

### Root-Cause Summary

1. **Samples are collected, not dropped**: `SelectMergeProfile` retains `92.6%` of cgroup CPU (`57.25 s / 61.84 s`).
2. **A `240,884`-byte `.eh_frame` gap in `onnxruntime 1.32.0`**: independent inspection of `onnxruntime_pybind11_state.cpython-311-x86_64-linux-gnu.so` (`SHA-256: f31fb5f2...`, `GNU Build ID: eaa6189d...`) with GNU `readelf` (`44,186` FDEs) confirms **`0` FDEs** across `[0x19027fc, 0x193d4f0)`. All `318 / 318` unnamed depth-1 ONNX samples fall inside this gap; `89.2%` (`41.300 s`, `258` samples) structurally match **`MlasConvNchwcFloatKernelFma3`** (`0x191eff0..0x1920480`) and its 4 `Single` helpers (`0x1920481..0x1920900`).
3. **Missing `.cfi_*` directives in MLAS x86_64 assembly sources**: auditing all `57` `.S`/`.s`/`.h` files in `microsoft/onnxruntime@v1.32.0` under `onnxruntime/core/mlas/lib/x86_64/` (`27` declaring `FUNCTION_ENTRY`) shows **`0 / 57`** files emit `.cfi_*` directives.
4. **Intentional conservative guard in `go.opentelemetry.io/ebpf-profiler@v0.0.202649`**: running `elfunwindinfo.Extract()` (`v0.0.202649`) directly on the `.so` returns `nil` for these PCs (`gap = 240,884 > MinimumGap (15)`). In `processmanager/execinfomanager/manager.go:494-500`, gaps exceeding `MinimumGap` are explicitly marked `UnwindInfoInvalid` (`STACK_DELTA_INVALID`) and propagated via `FallbackInfo` across delta-free pages (`manager.go:439-453`), which `support/ebpf/native_stack_trace.h:128-158` rejects with `ERR_NATIVE_STACK_DELTA_INVALID` rather than producing corrupted call stacks.

---

## Epistemological Boundaries

| Element | Status |
| :--- | :--- |
| `240,884`-byte `.eh_frame` gap (`[0x19027fc, 0x193d4f0)`, `0` FDEs) | **Measured in binary** (`readelf`) |
| `318` ONNX samples (`46.300 s`) falling inside this gap | **Measured in raw `pprof`** |
| `318 / 318` stacks at `stack_depth = 1` | **Measured in raw `pprof`** |
| `33 / 33` FDE-covered ONNX samples (`2.700 s`) at `stack_depth = 35..43` | **Measured in raw `pprof`** |
| `elfunwindinfo.Extract()` (`v0.0.202649`) returns `nil` for these PCs (`gap = 240,884 > 15`) | **Verified directly on upstream module** |
| `loadDeltas()` (`manager.go:495–499`) inserts `STACK_DELTA_INVALID` and propagates `FallbackInfo` | **Deduced from exact `v0.0.202649` source** |
| Individual runtime encounter of `STACK_DELTA_INVALID` in live BPF maps for each of the `318` samples (or attribution of `+1,390` host-wide `bpf_native_errors_stack_delta_invalid`) | **Not directly demonstrated at runtime** |

---

## Repository Structure

```text
ebpf-native-unwinding-investigation/
├── README.md
├── LICENSE                                         # MIT (for original scripts & reports)
├── .gitignore
├── reports/
│   ├── 2026-12-18-ebpf-vs-pyspy-1vcpu.en.md        # Full 5-round interleaved benchmark report (EN)
│   ├── 2026-12-18-ebpf-vs-pyspy-1vcpu.md           # Full 5-round interleaved benchmark report (FR)
│   └── 2026-12-18-upstream-onnxruntime-mlas-cfi.en.md  # Detailed ELF / MLAS / eBPF root-cause dossier
├── evidence/
│   └── 2026-12-18/
│       ├── metadata.txt                            # Exact versions, SHA-256, GNU Build ID, Docker digests
│       ├── s2_run1_onnx_samples_fde.csv            # All 351 ONNX leaf samples (PC, weight, depth, FDE, region)
│       ├── elf_sections.txt                        # `readelf -SW` output for onnxruntime_pybind11_state...so
│       └── checksums.sha256                        # SHA-256 verification for published evidence files
├── scripts/
│   ├── inspect_elf.py                              # Pure-Python ELF64 section & GNU Build ID inspector
│   ├── collect_cgroup_metrics.py                   # Cgroup v2 CPU / throttling / memory collector
│   ├── summarize_results.py                        # Multi-run median & min-max aggregator
│   ├── extract_pyroscope_per_run.py                # Per-run Pyroscope SelectMergeStacktraces extractor
│   ├── correlate_pprof_fde.py                      # Reproduces the 318/33 FDE contingency & CSV export
│   └── verify_otel_extract.go                      # Runs elfunwindinfo.Extract() (v0.0.202649) on target .so
└── upstream/
    ├── onnxruntime.md                              # Ready-to-post issue for microsoft/onnxruntime
    └── opentelemetry-ebpf-profiler.md              # Ready-to-post discussion for open-telemetry/opentelemetry-ebpf-profiler
```

> **What is intentionally excluded**: third-party binaries (`onnxruntime_pybind11_state...so`), the 25 MB raw `readelf` dump (`onnx_frames.txt`), and raw `pprof` JSON payloads (kept offline to avoid publishing unnecessary host/process metadata).

---

## Reproducing the Binary & Extractor Checks

1. **Verify published evidence integrity**:
   ```bash
   cd evidence/2026-12-18 && sha256sum -c checksums.sha256
   ```
2. **Reproduce the `readelf` FDE gap check** on `onnxruntime==1.32.0` (Linux x86_64, Python 3.11):
   ```bash
   SO=$(python3 -c 'import glob, onnxruntime, os; print(glob.glob(os.path.join(os.path.dirname(onnxruntime.__file__), "capi", "onnxruntime_pybind11_state*.so"))[0])')
   readelf --wide --debug-dump=frames-interp "$SO" > /tmp/onnx_frames.txt
   python3 scripts/correlate_pprof_fde.py --frames /tmp/onnx_frames.txt --check-addrs
   ```
3. **Reproduce `elfunwindinfo.Extract()` from `go.opentelemetry.io/ebpf-profiler@v0.0.202649`**:
   ```bash
   cp "$SO" /tmp/target.so
   docker run --rm -v "/tmp/target.so:/target.so:ro" -v "$PWD/scripts/verify_otel_extract.go:/main.go:ro" golang:latest bash -c \
     'mkdir -p /tmp/check && cd /tmp/check && cp /main.go . && go mod init check && go get go.opentelemetry.io/ebpf-profiler@v0.0.202649 && go mod tidy && go run .'
   rm -f /tmp/target.so
   ```

---

## Upstream References

* OpenTelemetry eBPF Profiler (`v0.0.202649`):
  * [`processmanager/execinfomanager/manager.go#L439-L453`](https://github.com/open-telemetry/opentelemetry-ebpf-profiler/blob/v0.0.202649/processmanager/execinfomanager/manager.go#L439-L453) (`FallbackInfo` propagation across delta-free pages & `fallbackInfo = info`)
  * [`processmanager/execinfomanager/manager.go#L495-L499`](https://github.com/open-telemetry/opentelemetry-ebpf-profiler/blob/v0.0.202649/processmanager/execinfomanager/manager.go#L495-L499) (`UnwindInfoInvalid` synthesis on gaps > `MinimumGap`)
  * [`support/ebpf/native_stack_trace.h#L120-L163`](https://github.com/open-telemetry/opentelemetry-ebpf-profiler/blob/v0.0.202649/support/ebpf/native_stack_trace.h#L120-L163) (`get_stack_delta` & `STACK_DELTA_INVALID`)
  * [`support/ebpf/native_stack_trace.ebpf.c#L175-L191`](https://github.com/open-telemetry/opentelemetry-ebpf-profiler/blob/v0.0.202649/support/ebpf/native_stack_trace.ebpf.c#L175-L191) (native unwind loop)
  * [`nativeunwind/stackdeltatypes/stackdeltatypes.go#L16-L25`](https://github.com/open-telemetry/opentelemetry-ebpf-profiler/blob/v0.0.202649/nativeunwind/stackdeltatypes/stackdeltatypes.go#L16-L25) (`MinimumGap = 15` & `UnwindInfoInvalid`)
* ONNX Runtime (`v1.32.0`):
  * [`onnxruntime/core/mlas/lib/x86_64/asmmacro.h#L35-L73`](https://github.com/microsoft/onnxruntime/blob/v1.32.0/onnxruntime/core/mlas/lib/x86_64/asmmacro.h#L35-L73) (`FUNCTION_ENTRY` & `add_immed`)
  * [`onnxruntime/core/mlas/lib/x86_64/SconvKernelFma3.S#L64-L98`](https://github.com/microsoft/onnxruntime/blob/v1.32.0/onnxruntime/core/mlas/lib/x86_64/SconvKernelFma3.S#L64-L98) & [`#L242-L245`](https://github.com/microsoft/onnxruntime/blob/v1.32.0/onnxruntime/core/mlas/lib/x86_64/SconvKernelFma3.S#L242-L245) (`ComputeBlock` & kernel instantiations)
  * [`onnxruntime/core/mlas/lib/x86_64/SconvKernelCommon.h#L32-L51`](https://github.com/microsoft/onnxruntime/blob/v1.32.0/onnxruntime/core/mlas/lib/x86_64/SconvKernelCommon.h#L32-L51) & [`#L347-L421`](https://github.com/microsoft/onnxruntime/blob/v1.32.0/onnxruntime/core/mlas/lib/x86_64/SconvKernelCommon.h#L347-L421) (stack offsets, prologue, `BiasFilter`, epilogue & helpers)

## License

Original scripts, reports, and documentation in this repository are licensed under the [MIT License](./LICENSE). Referenced upstream code and projects remain under their respective licenses (Apache-2.0 for OpenTelemetry, MIT for ONNX Runtime).
