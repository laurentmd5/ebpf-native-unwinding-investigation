# GitHub Discussion Draft — `open-telemetry/opentelemetry-ebpf-profiler`

> **Title**: `Native unwinding coverage on ONNX Runtime 1.32.0 MLAS x86_64 assembly kernels without .eh_frame FDEs (v0.0.202649)`

---

### Context
While benchmarking `otelcol-ebpf-profiler:0.167.0` (`go.opentelemetry.io/ebpf-profiler v0.0.202649`, 20 Hz, exporting to Grafana Pyroscope) on a 1 vCPU Python 3.11 + ONNX Runtime `1.32.0` inference container (`x86_64`, Linux `6.8.0-147-generic`), we noticed that Pyroscope's `SelectMergeStacktraces` flamegraph showed only ~16.0% of container cgroup CPU (`9.90 s / 61.84 s` on `S2_run1`), while raw `pprof` (`SelectMergeProfile`) retained `57.25 s` (`92.6%` of cgroup CPU).

This is **not** a bug report against `opentelemetry-ebpf-profiler` — our investigation indicates that the profiler's `STACK_DELTA_INVALID` handling is intentional and conservative. We are sharing our reproducible findings to ask whether diagnostic visibility for large `.eh_frame` gaps would be useful.

### Key Observations (`S2_run1`)
Target binary: `onnxruntime_pybind11_state.cpython-311-x86_64-linux-gnu.so` (`onnxruntime 1.32.0`, `36,611,432` bytes, `SHA-256: f31fb5f25aea85032805e0722c07a41443a23c8b612c7238dbea3cf67e9042ba`, `GNU Build ID: eaa6189d5b71bd0dc3c7c8cbbf2b50691a31c4f6`, stripped `.symtab`).

Cross-referencing all **351** ONNX leaf samples (`49.000 s`) against all **44,186 FDEs** independently extracted via `readelf --wide --debug-dump=frames-interp`:

| ONNX Sample Status | FDE Coverage (`readelf`) | Samples | CPU Weight | `stack_depth` |
| :--- | :---: | :---: | :---: | :---: |
| `UNNAMED` | `NO_FDE` | **318** | **`46.300 s`** | `min=1, max=1` |
| `UNNAMED` | `FDE` | 0 | `0.000 s` | — |
| `NAMED` | `FDE` | **33** | **`2.700 s`** | `min=35, max=43` (unwound to `Session.run`) |
| `NAMED` | `NO_FDE` | 0 | `0.000 s` | — |

* All 318 uncovered samples fall inside a single contiguous `240,884`-byte `.eh_frame` gap `[0x19027fc, 0x193d4f0)` containing MLAS x86_64 hand-written assembly kernels (`0 / 57` files in `onnxruntime/core/mlas/lib/x86_64/` at `v1.32.0` contain `.cfi_*` directives; `89.2%` of the uncovered weight maps structurally to `MlasConvNchwcFloatKernelFma3` and its helpers).
* Running `elfunwindinfo.Extract()` from `go.opentelemetry.io/ebpf-profiler@v0.0.202649` directly on this `.so` returns `nil` for these PCs (`prev=[0x1902480..0x19027fc)`, `next=[0x193d4f0..0x193d86c)`, `gap=240884 > MinimumGap(15)`), while returning a valid `BasicBlock` for the positive control `0x0917aa4`.
* In `v0.0.202649`, [`processmanager/execinfomanager/manager.go#L495-L499`](https://github.com/open-telemetry/opentelemetry-ebpf-profiler/blob/v0.0.202649/processmanager/execinfomanager/manager.go#L495-L499) synthesizes `UnwindInfoInvalid` (`STACK_DELTA_INVALID`) on gaps > `MinimumGap` and propagates it via `FallbackInfo` ([`manager.go#L439-L453`](https://github.com/open-telemetry/opentelemetry-ebpf-profiler/blob/v0.0.202649/processmanager/execinfomanager/manager.go#L439-L453)), which [`support/ebpf/native_stack_trace.h#L128-L158`](https://github.com/open-telemetry/opentelemetry-ebpf-profiler/blob/v0.0.202649/support/ebpf/native_stack_trace.h#L128-L158) rejects with `ERR_NATIVE_STACK_DELTA_INVALID`.
* *(Caveat: we verified `elfunwindinfo.Extract()` directly and reconstructed the `loadDeltas()` path from `v0.0.202649` source; we did not inspect live kernel BPF maps nor individually attribute the `+1,390` host-wide `bpf_native_errors_stack_delta_invalid` increments to these 318 samples.)*

### Questions for Maintainers
Given that refusing to unwind across large `.eh_frame` gaps is an important safeguard against corrupted call stacks (and we are raising the missing `.cfi_*` directives upstream with `microsoft/onnxruntime`):
1. Would exposing optional diagnostic logging or metrics when `loadDeltas()` encounters large uncovered executable regions (e.g., > 64 KiB) help users immediately distinguish missing binary CFI metadata from profiler misconfiguration?
2. Are there any known plans or guidance for workloads heavily dependent on hand-written SIMD assembly kernels lacking `.eh_frame` FDEs (and reusing `rbp` as a general-purpose register)?

Full reproducible dossier & scripts: `https://github.com/laurentmd5/ebpf-native-unwinding-investigation`
