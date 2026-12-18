# Upstream Technical Dossier — Native eBPF Unwinding Coverage Gap in ONNX Runtime `1.32.0` MLAS x86_64 Assembly Kernels

> **Context**: Follow-up root-cause investigation from the 1 vCPU Python + ONNX Runtime benchmark ([FR](./2026-12-18-ebpf-vs-pyspy-1vcpu.md) · [EN](./2026-12-18-ebpf-vs-pyspy-1vcpu.en.md)).  
> **Intended audience**: Technical discussion with **`open-telemetry/opentelemetry-ebpf-profiler`** maintainers and/or CFI enhancement issue for **`microsoft/onnxruntime`**.  
> **Scope & Tone**: This report documents a reproducible unwinding coverage limitation observed on a real AI inference workload. It is **not** presented as a confirmed bug in OpenTelemetry eBPF Profiler: the `STACK_DELTA_INVALID` behavior observed in `v0.0.202649` appears intentional and conservative.

---

## 1. Summary

While profiling a 1 vCPU FastAPI + InsightFace (`SCRFD` + `ArcFace`) inference container running **`onnxruntime 1.32.0`** (PyPI Linux x86_64 wheel) with **`otelcol-ebpf-profiler:0.167.0`** (`go.opentelemetry.io/ebpf-profiler v0.0.202649`) exporting to Grafana Pyroscope:

1. **Samples are collected, not dropped**: on `S2_run1` (120 s load), Pyroscope's raw `pprof` (`SelectMergeProfile`) retains **`57.25 s`** (`92.6%` of the `61.84 s` container cgroup CPU), whereas the aggregated flamegraph (`SelectMergeStacktraces`) displays only **`9.90 s`** (`16.0%` of cgroup CPU / `17.3%` of raw `pprof`).
2. **Exact separation by `.eh_frame` FDE coverage and stack depth**: across all **351** raw `pprof` samples whose leaf PC belongs to `onnxruntime_pybind11_state.cpython-311-x86_64-linux-gnu.so` (`49.000 s`), cross-referencing against all **`44,186` FDEs** independently extracted with GNU `readelf` yields a 100% clean bimodal split:
   * **`318 / 318` `UNNAMED` samples (`46.300 s`)** have their leaf PC outside any FDE (`NO_FDE`) and **`stack_depth = 1`** (`min = 1, max = 1`).
   * **`33 / 33` `NAMED` samples (`2.700 s`)** have their leaf PC covered by an FDE (`FDE`) and **`stack_depth = 35..43`** (unwound cleanly up to Python `Session.run`).
3. **Binary & source origin**: all `318` uncovered samples fall inside a single contiguous **`240,884`-byte** `.eh_frame` gap (`[0x19027fc, 0x193d4f0)`) containing x86_64 MLAS hand-written assembly kernels. **`89.2%`** (`41.300 s`, `258` samples) of the uncovered weight is concentrated in **`MlasConvNchwcFloatKernelFma3`** (`0x191eff0..0x1920480`) and its 4 `Single` helpers (`0x1920481..0x1920900`). In `microsoft/onnxruntime@v1.32.0`, **`0 / 57`** files under `onnxruntime/core/mlas/lib/x86_64/` emit `.cfi_*` directives.
4. **Profiler extraction verification**: running `elfunwindinfo.Extract()` from **`go.opentelemetry.io/ebpf-profiler@v0.0.202649`** directly on the exact `.so` binary confirms `intervals.Find(pc) == nil` across `[0x19027fc, 0x193d4f0)` with `gap = 240,884 > MinimumGap (15)`. In `processmanager/execinfomanager/manager.go:495–499`, gaps larger than `MinimumGap` are explicitly mapped to `UnwindInfoInvalid` (`STACK_DELTA_INVALID`) and propagated as `FallbackInfo` across delta-free pages (`0x191`, `0x192`, start of `0x193`).

---

## 2. Exact Binary & Component Identity

| Component | Exact Version / Digest / Checksum |
| :--- | :--- |
| Host OS / Kernel / Arch | `Ubuntu 24.04.5 LTS` / `Linux 6.8.0-147-generic` / `x86_64` (`kvm`) |
| Python / ONNX Runtime | `Python 3.11.18` / `onnxruntime 1.32.0` (official PyPI Linux x86_64 wheel) |
| Target Shared Library | `onnxruntime_pybind11_state.cpython-311-x86_64-linux-gnu.so` (`36,611,432` bytes) |
| Shared Library `SHA-256` | `f31fb5f25aea85032805e0722c07a41443a23c8b612c7238dbea3cf67e9042ba` |
| Shared Library `GNU Build ID` | `eaa6189d5b71bd0dc3c7c8cbbf2b50691a31c4f6` |
| ELF Sections Present | `.eh_frame` (`2,197,696` B), `.eh_frame_hdr` (`353,500` B, `44,186` FDEs), `.dynsym` (only `PyInit_onnxruntime_pybind11_state` defined); `.symtab` and `.debug_*` **absent** (`stripped`) |
| OTel Collector Image | `ghcr.io/open-telemetry/opentelemetry-collector-releases/opentelemetry-collector-ebpf-profiler:0.167.0@sha256:03ac5a8e7efb99236b110e52327d5c3c43b789f3e67d7505fb7c0c68f15bc7d1` |
| Embedded Profiler Module | `go.opentelemetry.io/ebpf-profiler v0.0.202649` |
| Pyroscope Backend Image | `grafana/pyroscope@sha256:ffa320ec820b7d0b3c4f043d50c322172a7efad3c66a2eb3e2b3d18b9f58ecbd` |
| Campaign Evidence Archive | `results/20261218T202648Z/upstream_evidence/` (`metadata.txt`, `s2_run1_onnx_samples_fde.csv`, `s2_run1_pprof.json`, `onnx_frames.txt`, `elf_sections.txt`, `mlas_disassembly.txt`, verified via `checksums.sha256`) |

---

## 3. Observed Profile Discrepancy (`S2_run1`)

Window: `2026-12-18T20:37:18Z` $\rightarrow$ `2026-12-18T20:39:21Z` (120 s sustained load, `1 req/s`, `100% HTTP 200`, `20 Hz` eBPF sampling).

| Source | CPU Total | Share of Cgroup | Notes |
| :--- | :---: | :---: | :--- |
| Container cgroup v2 (`cpu.stat`) | `61.84 s` | `100.0%` | Ground-truth CPU usage |
| Pyroscope `SelectMergeProfile` (raw `pprof`) | `57.25 s` | `92.6%` | `164` named samples (`9.90 s`) + `339` unnamed depth-1 samples (`47.35 s`) |
| Pyroscope `SelectMergeStacktraces` (flamegraph) | `9.90 s` | `16.0%` | Exact match with the `164` named samples (`17.3%` of raw `pprof`) |

Note on the two distinct layers:
* **Unwinding**: `318 / 339` unnamed samples (`46.300 s`) have `stack_depth = 1` in `onnxruntime_pybind11_state...so` (remaining `1.05 s` in `cv2.abi3.so`).
* **Symbolication & Flamegraph rendering**: because `.symtab` is absent, these depth-1 locations have valid `address`, `mappingId`, and `buildId`, but `lines = []` (no `Function.Name`). When unwinding succeeds (e.g., `0x0917aa4`, depth 43), even though the C++ ONNX frames remain anonymous, the Python caller frames (`Session.run` $\rightarrow$ `ArcFaceONNX.get_feat` $\rightarrow$ `FaceAnalyzer.extract_selfie_face`) are named and therefore included in `SelectMergeStacktraces`.

---

## 4. Independent GNU `readelf` FDE Contingency & Stack-Depth Breakdown

All `44,186` FDEs were independently extracted using `readelf --wide --debug-dump=frames-interp` and checked with `[pc_start, pc_end)` interval membership against every ONNX leaf sample (`n = 351`, total weight `49.000 s`) in `s2_run1_pprof.json`:

| Sample Status | FDE Coverage (`readelf`) | Samples | CPU Weight | `stack_depth` Distribution |
| :--- | :---: | :---: | :---: | :--- |
| `UNNAMED` | `NO_FDE` | **318** | **`46.300 s`** | `min = 1, max = 1` (`318 / 318` strictly depth 1) |
| `UNNAMED` | `FDE` | **0** | `0.000 s` | — |
| `NAMED` | `FDE` | **33** | **`2.700 s`** | `min = 35, max = 43` (`35`: 1, `37`: 1, `38`: 2, `39`: 6, `40`: 11, `41`: 2, `42`: 3, `43`: 7) |
| `NAMED` | `NO_FDE` | **0** | `0.000 s` | — |

### 4.1 `.eh_frame` Gap Boundaries Confirmed by `readelf`

```text
FDE before gap : pc=0000000001902480..00000000019027fc
Gap            : [0x19027fc, 0x193d4f0)  ->  240,884 bytes, 0 overlapping FDEs
FDE after gap  : pc=000000000193d4f0..000000000193d4f5
Positive ctrl  : 0x0917aa4 covered by FDE pc=0000000000917a20..0000000000917ab3 (depth 43)
```

### 4.2 Top Uncovered ONNX Samples (`s2_run1_onnx_samples_fde.csv`)

```csv
leaf_pc_hex,weight_ns,stack_depth,status,fde_status,fde_range,mlas_region
0x191f185,650000000,1,UNNAMED,NO_FDE,,MlasConvNchwcFloatKernelFma3
0x191f277,600000000,1,UNNAMED,NO_FDE,,MlasConvNchwcFloatKernelFma3
0x191f342,550000000,1,UNNAMED,NO_FDE,,MlasConvNchwcFloatKernelFma3
0x191f319,500000000,1,UNNAMED,NO_FDE,,MlasConvNchwcFloatKernelFma3
0x191f1cd,500000000,1,UNNAMED,NO_FDE,,MlasConvNchwcFloatKernelFma3
0x191f250,450000000,1,UNNAMED,NO_FDE,,MlasConvNchwcFloatKernelFma3
0x191f34c,450000000,1,UNNAMED,NO_FDE,,MlasConvNchwcFloatKernelFma3
0x191f347,400000000,1,UNNAMED,NO_FDE,,MlasConvNchwcFloatKernelFma3
0x191f2dc,400000000,1,UNNAMED,NO_FDE,,MlasConvNchwcFloatKernelFma3
```

---

## 5. MLAS Kernel Identification & Source Audit (`microsoft/onnxruntime@v1.32.0`)

### 5.1 Breakdown of the `318` Uncovered Samples (`46.300 s`) by MLAS Region

| ELF Address Range (inside `[0x19027fc, 0x193d4f0)`) | Identified MLAS Kernel / Region | Samples | CPU Weight | Share of `46.300 s` |
| :--- | :--- | :---: | :---: | :---: |
| `0x191eff0..0x1920480` (`5,264` B) | **`MlasConvNchwcFloatKernelFma3`** (body) | **222** | **`37.000 s`** | **`79.9%`** |
| `0x1920481..0x1920900` | **`MlasConvNchwcFloatSingleFma3Filter{1..4}`** (helpers) | **36** | **`4.300 s`** | **`9.3%`** |
| `0x1909000..0x190afff` & `0x1920900..0x1920fff` | Other MLAS routines in the same gap (AVX post-process calls `0x1909d72..0x190a2ac`, contiguous FMA3 conv kernels) | 48 | `3.850 s` | `8.3%` |
| `0x191cbc0..0x191e710` | `MlasGemmFloatKernelFma3` | 8 | `0.950 s` | `2.1%` |
| `0x191e710..0x191eff0` | `MlasConvNchwFloatKernelFma3` (without `BiasFilter`) | 4 | `0.200 s` | `0.4%` |
| **Total** | **Uncovered MLAS x86_64 assembly region** | **318** | **`46.300 s`** | **`100.0%`** |

### 5.2 Structural Match (Stripped Binary): `0x191eff0..0x1920480` $\leftrightarrow$ `MlasConvNchwcFloatKernelFma3`

Because `.symtab` is stripped, function identity is established by structural match between `objdump -d -M intel` (`0x191eff0..0x1920480`) and `SconvKernelFunction Nchwc, 8, Fma3, BiasFilter` (`onnxruntime/core/mlas/lib/x86_64/SconvKernelFma3.S:243` + `SconvKernelCommon.h:32–425` at tag `v1.32.0`):

* **Prologue (`0x191eff0..0x191f015`)**: pushes 7 registers (`rbp, rbx, r15, r14, r13, r12, rsi`), adjusts `rsi` by `+128` via `0x191effa: sub rsi, 0xffffffffffffff80` (`add_immed rsi, 4*8*4` in `asmmacro.h:70`, emitted exclusively when `BiasFilter` is enabled on `Nchwc`), loads exact stack frame offsets (`[rsp+0x40]` = `InputStride`, `[rsp+0x48]` = `FilterStride`, `[rsp+0x58]` = `KernelHeight`, `[rsp+0x60]` = `KernelWidth`, `[rsp+0x80]` = `OutputCountLeftPad`, `[rsp+0x88]` = `OutputCount`), and dispatches `FilterCount` via `cmp r11, 3` / `cmp r11, 2`.
* **Inner 8-channel NCHWc FMA3 loop (`0x191f09e..0x191f34c`)**: 12 vector accumulators (`ymm0..ymm11`), 3 broadcast inputs (`ymm13..ymm15`), 8 unrolled channel steps (`-0x80` to `+0x60` by `0x20`). `0x191f167..0x191f1c8` matches `SconvKernelFma3.S:72–96` (`OutputCount=3`, `FilterCount=4`) instruction-for-instruction, including the hottest sampled PC `0x191f185: vfmadd231ps ymm4,ymm14,ymm12` (`SconvKernelFma3.S:83`).
* **Epilogue & helpers**: `0x1920472: vzeroupper; pop rsi; pop r12..rbp; ret` (`0x1920480`), followed by the 4 `MlasConvNchwcFloatSingleFma3Filter{1..4}` helpers at `0x1920481`, `0x192055b`, `0x192067d`, and `0x19207d6`.
* **Note on `rbp`**: in the identified convolution kernels (`SconvKernelFma3.S:126` & `SconvKernelCommon.h:361`, `mov rbp, r8`), `rbp` is repurposed as `DilationWidth`, so conventional frame-pointer unwinding cannot reliably recover the caller chain for these functions. *(This is verified for the inspected kernels and not generalized to every routine inside the `240,884`-byte gap.)*
* **Identification scope**: this identification is based on instruction patterns, function prologue/epilogue structure, and correspondence with the `v1.32.0` source macros; the stripped binary does not provide internal function symbols to establish symbol-level identity.

### 5.3 MLAS Source CFI Audit (`microsoft/onnxruntime@v1.32.0`)

Auditing all `.S`, `.s`, and `.h` files under `onnxruntime/core/mlas/lib/x86_64/` at tag `v1.32.0`:
* **Files inspected**: `57`
* **Files declaring `FUNCTION_ENTRY`**: `27` (`asmmacro.h:35–47` emits `.globl` and `.type @function`, no `.cfi_startproc` / `.cfi_endproc`)
* **Files containing `.cfi_*` directives**: **`0 / 57`**

Because GNU Assembler does not generate `.eh_frame` FDEs for hand-written `.S` files without `.cfi_*` directives, the missing unwind tables originate at assembly time (not at link time).

---

## 6. Direct Verification Against `go.opentelemetry.io/ebpf-profiler@v0.0.202649`

### 6.1 Running `elfunwindinfo.Extract()` (`v0.0.202649`) on the Exact `.so`

Running `elfunwindinfo.Extract(os.DirFS("/"), "target.so")` from `go.opentelemetry.io/ebpf-profiler@v0.0.202649` directly on `onnxruntime_pybind11_state.cpython-311-x86_64-linux-gnu.so` outputs:

```text
Total BasicBlocks extraits par v0.0.202649 : 40190 (NumDeltas=321578, MinimumGap=15)

PC 0x0917aa4 -> TROUVÉ BasicBlock [0x917a20..0x917b74) (1 deltas) first={Offset:0 Info:{Flags:0 BaseReg:3 AuxBaseReg:0 MergeOpcode:0 Param:8 AuxParam:0}}
PC 0x191f185 -> NIL | prev=[0x1902480..0x19027fc) next=[0x193d4f0..0x193d86c) | gap=240884 > MinimumGap(15) => insertInvalid=true | pages 0x190..0x193 (PC page=0x191)
PC 0x1920481 -> NIL | prev=[0x1902480..0x19027fc) next=[0x193d4f0..0x193d86c) | gap=240884 > MinimumGap(15) => insertInvalid=true | pages 0x190..0x193 (PC page=0x192)
PC 0x191e710 -> NIL | prev=[0x1902480..0x19027fc) next=[0x193d4f0..0x193d86c) | gap=240884 > MinimumGap(15) => insertInvalid=true | pages 0x190..0x193 (PC page=0x191)
PC 0x191cbc0 -> NIL | prev=[0x1902480..0x19027fc) next=[0x193d4f0..0x193d86c) | gap=240884 > MinimumGap(15) => insertInvalid=true | pages 0x190..0x193 (PC page=0x191)
```

### 6.2 Userspace Map Loader (`processmanager/execinfomanager/manager.go`, `v0.0.202649`)

Lines `494–500` explicitly synthesize `UnwindInfoInvalid` whenever consecutive `BasicBlock`s are separated by more than `sdtypes.MinimumGap` (`15` bytes, `stackdeltatypes.go:18`), and lines `439–453` propagate `fallbackInfo` across delta-free 64 KiB pages (`0x191`, `0x192`, and the prefix of `0x193`):

```go
// processmanager/execinfomanager/manager.go:494-500 (v0.0.202649)
// Check if blocks are far apart or last block
if blockIndex+1 == len(intervals.Blocks) || block.End+sdtypes.MinimumGap < intervals.Blocks[blockIndex+1].Start {
    if err := addDelta(block.End, sdtypes.UnwindInfoInvalid); err != nil {
        return 0, err
    }
}
```

### 6.3 Kernel Unwinder (`support/ebpf/native_stack_trace.h`, `v0.0.202649`)

Lines `120–158` resolve delta-free pages via `desc->fallbackInfo` and terminate native unwinding on `STACK_DELTA_INVALID`:

```c
// support/ebpf/native_stack_trace.h:128-158 (v0.0.202649)
u32 info = desc->fallbackInfo;
if (desc->numPairs != 0) {
  ...
}
if (info == STACK_DELTA_INVALID) {
stack_delta_invalid:
  state->error_metric = metricID_UnwindNativeErrStackDeltaInvalid;
  return ERR_NATIVE_STACK_DELTA_INVALID;
}
```

In `support/ebpf/native_stack_trace.ebpf.c:175–186`, the leaf native frame is pushed *before* `unwind_one_frame()` is called; returning `ERR_NATIVE_STACK_DELTA_INVALID` breaks the unwind loop, leaving a depth-1 stack trace. On `S2_run1`, the host-wide counter `bpf_native_errors_stack_delta_invalid` increased by `+1,390` over the 120 s load window (vs `321` accumulated before load).

---

## 7. Epistemological Boundaries (What Is Proven vs Not Yet Directly Proven)

| Element | Status |
| :--- | :--- |
| `240,884`-byte `.eh_frame` gap (`[0x19027fc, 0x193d4f0)`, `0` FDEs) | **Measured in binary** (`readelf`) |
| `318` ONNX samples (`46.300 s`) falling inside this gap | **Measured in raw `pprof`** |
| `318 / 318` stacks at `stack_depth = 1` | **Measured in raw `pprof`** |
| `33 / 33` FDE-covered ONNX samples (`2.700 s`) at `stack_depth = 35..43` | **Measured in raw `pprof`** |
| `elfunwindinfo.Extract()` (`v0.0.202649`) returns `nil` for these PCs (`gap = 240,884 > 15`) | **Verified directly on upstream module** |
| `loadDeltas()` (`manager.go:495–499`) inserts `STACK_DELTA_INVALID` and propagates `FallbackInfo` | **Deduced from exact `v0.0.202649` source** |
| Individual runtime encounter of `STACK_DELTA_INVALID` in live BPF maps for each of the `318` samples (or attribution of `+1,390` host-wide `bpf_native_errors_stack_delta_invalid`) | **Not directly demonstrated at runtime** |

Generalization beyond `onnxruntime 1.32.0` Linux x86_64 is also outside the scope of this measurement.

---

## 8. Discussion Questions for Upstream Maintainers

1. **For `microsoft/onnxruntime`**: Would adding standard GAS CFI annotations (`.cfi_startproc` / `.cfi_def_cfa_offset` / `.cfi_offset` / `.cfi_endproc`) to `onnxruntime/core/mlas/lib/x86_64/` (starting with `asmmacro.h` and `SconvKernelCommon.h` / `FgemmKernelCommon.h`) be welcome? These directives generate unwind metadata without adding runtime instrumentation to the assembly routines (expected cost limited to additional binary metadata) and would restore `.eh_frame`-based native stack reconstruction, including for the OpenTelemetry eBPF Profiler configuration evaluated here.
2. **For `open-telemetry/opentelemetry-ebpf-profiler`**: Given that `STACK_DELTA_INVALID` on large `.eh_frame` gaps is an intentional safety guard against corrupted stacks, would exposing per-executable or per-gap diagnostic telemetry (e.g., logging or counting large uncovered `.text` regions during `loadDeltas()`) help operators immediately recognize missing CFI metadata in native ML libraries?
