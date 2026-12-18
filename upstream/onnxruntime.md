# GitHub Issue Draft — `microsoft/onnxruntime`

> **Title**: `[MLAS][Linux x86_64] Missing .cfi_* directives in onnxruntime/core/mlas/lib/x86_64/ assembly kernels prevent .eh_frame-based stack unwinding`

---

### Describe the Issue
In the official Linux x86_64 wheel for `onnxruntime 1.32.0`, the hand-written MLAS x86_64 assembly kernels under `onnxruntime/core/mlas/lib/x86_64/` do not emit GAS CFI directives (`.cfi_startproc`, `.cfi_def_cfa_offset`, `.cfi_offset`, `.cfi_endproc`).

As a result, `onnxruntime_pybind11_state.cpython-311-x86_64-linux-gnu.so` contains a contiguous `240,884`-byte `.eh_frame` gap (`[0x19027fc, 0x193d4f0)`) with `0` FDEs covering the MLAS x86_64 assembly routines.

For the identified kernels that repurpose `rbp` as a general-purpose register (e.g., `mov rbp, r8` in `SconvKernelCommon.h:361`), conventional frame-pointer unwinding cannot reliably recover the caller chain. The missing FDE coverage also prevents `.eh_frame`-based unwinding across these code regions. This affects unwinders that rely on `.eh_frame` coverage for native stack reconstruction, including the OpenTelemetry eBPF Profiler configuration used in this investigation.

### Exact Binary & Source Evidence (`v1.32.0`)
* **Package**: `onnxruntime==1.32.0` (Linux x86_64 PyPI wheel, Python 3.11)
* **Binary**: `onnxruntime_pybind11_state.cpython-311-x86_64-linux-gnu.so` (`36,611,432` bytes)
* **SHA-256**: `f31fb5f25aea85032805e0722c07a41443a23c8b612c7238dbea3cf67e9042ba`
* **GNU Build ID**: `eaa6189d5b71bd0dc3c7c8cbbf2b50691a31c4f6`
* **Source audit (`v1.32.0`, `onnxruntime/core/mlas/lib/x86_64/`)**:
  * `57` `.S`/`.s`/`.h` files inspected
  * `27` files using `FUNCTION_ENTRY` (`asmmacro.h:35-47`)
  * **`0 / 57` files containing `.cfi_*` directives**
* **Independent `readelf` check** (`readelf --wide --debug-dump=frames-interp`, `44,186` FDEs total):
  * FDE before gap: `0x1902480..0x19027fc`
  * Gap `[0x19027fc, 0x193d4f0)`: **`0` FDEs** (`240,884` bytes)
  * FDE after gap: `0x193d4f0..0x193d4f5`

### Real-World Profiling Impact
On a CPU inference workload (InsightFace `SCRFD` + `ArcFace`, 120 s @ 1 req/s, profiled with OpenTelemetry eBPF Profiler `v0.167.0` / `go.opentelemetry.io/ebpf-profiler v0.0.202649`):
* **318 / 318** ONNX samples (`46.300 s`, `80.9%` of the `57.25 s` raw `pprof` CPU) landed inside `[0x19027fc, 0x193d4f0)` and were observed with **`stack_depth = 1`**. Of this uncovered weight, `89.2%` (`41.300 s`, `258` samples) structurally match `MlasConvNchwcFloatKernelFma3` (`0x191eff0..0x1920480`) and its 4 `Single` helpers (`0x1920481..0x1920900`). The identification is based on instruction patterns, function prologue/epilogue structure and correspondence with the `v1.32.0` source macros; the stripped binary does not provide internal function symbols to establish symbol-level identity.
* **33 / 33** ONNX samples (`2.700 s`) whose leaf PC was covered by an FDE (e.g. `0x0917aa4` in `0x917a20..0x917ab3`) unwound cleanly to **`stack_depth = 35..43`** up to Python `Session.run`.

### Suggested Improvement
Add standard GAS CFI directives (`.cfi_startproc`, `.cfi_def_cfa_offset`, `.cfi_offset`, `.cfi_endproc`) to the Linux/ELF macros in `onnxruntime/core/mlas/lib/x86_64/asmmacro.h` and the kernel prologues/epilogues (starting with `SconvKernelCommon.h` and `FgemmKernelCommon.h`). These directives generate unwind metadata without adding runtime instrumentation to the assembly routines; the expected cost is limited to additional binary metadata, while restoring `.eh_frame`-based native stack reconstruction on Linux x86_64.

Full reproducible dossier & scripts: `https://github.com/laurentmd5/ebpf-native-unwinding-investigation`
