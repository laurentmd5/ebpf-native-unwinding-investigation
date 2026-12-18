#!/usr/bin/env python3
"""
Correlate raw Pyroscope SelectMergeProfile JSON (pprof) leaf PCs against
independent GNU `readelf --wide --debug-dump=frames-interp` FDE intervals.

Usage:
  # 1. Verify known MLAS addresses against a readelf frames dump:
  python3 correlate_pprof_fde.py --frames /tmp/onnx_frames.txt --check-addrs

  # 2. Reproduce the 318/33 contingency table and export CSV from raw pprof JSON:
  python3 correlate_pprof_fde.py \
      --pprof /tmp/s2_run1_pprof.json \
      --frames /tmp/onnx_frames.txt \
      --out-csv evidence/2026-12-18/s2_run1_onnx_samples_fde.csv
"""

from __future__ import annotations

import argparse
import bisect
import csv
import json
import re
from collections import Counter, defaultdict
from pathlib import Path

FDE_RE = re.compile(r"FDE .*pc=([0-9a-f]+)\.\.([0-9a-f]+)")


def load_fdes(frames_path: Path) -> tuple[list[tuple[int, int]], list[int]]:
    fdes = sorted(
        (int(m.group(1), 16), int(m.group(2), 16))
        for line in frames_path.read_text(encoding="utf-8", errors="replace").splitlines()
        if (m := FDE_RE.search(line))
    )
    return fdes, [a for a, _ in fdes]


def find_fde(pc: int, fdes: list[tuple[int, int]], starts: list[int]) -> str:
    idx = bisect.bisect_right(starts, pc) - 1
    if idx >= 0 and fdes[idx][0] <= pc < fdes[idx][1]:
        return f"0x{fdes[idx][0]:x}..0x{fdes[idx][1]:x}"
    return ""


def mlas_bucket(pc: int) -> str:
    if 0x191EFF0 <= pc < 0x1920481:
        return "MlasConvNchwcFloatKernelFma3"
    if 0x1920481 <= pc < 0x1920900:
        return "MlasConvNchwcFloatSingleFma3*"
    if 0x191E710 <= pc < 0x191EFF0:
        return "MlasConvNchwFloatKernelFma3"
    if 0x191CBC0 <= pc < 0x191E710:
        return "MlasGemmFloatKernelFma3"
    if 0x19027FC <= pc < 0x193D4F0:
        return "other_in_eh_frame_gap"
    return "covered_region"


def check_reference_addrs(fdes: list[tuple[int, int]], starts: list[int]) -> None:
    targets = [
        (0x0917AA4, "Positive control (unwound -> Session.run)"),
        (0x190A000, "MLAS post-processing helper called by NCHWC"),
        (0x191CBC0, "MlasGemmFloatKernelFma3"),
        (0x191E710, "MlasConvNchwFloatKernelFma3"),
        (0x191EFF0, "MlasConvNchwcFloatKernelFma3 (body)"),
        (0x1920481, "MlasConvNchwcFloatSingleFma3Filter1 (helper)"),
        (0x19207D6, "MlasConvNchwcFloatSingleFma3Filter4 (helper)"),
    ]
    print(f"Total FDEs parsed from readelf: {len(fdes)}")
    for addr, label in targets:
        fde = find_fde(addr, fdes, starts)
        status = f"COVERED by {fde}" if fde else "0 FDE covering this address"
        print(f"  0x{addr:07x} ({label:46s}) -> {status}")


def analyze_pprof(
    pprof_path: Path,
    fdes: list[tuple[int, int]],
    starts: list[int],
    out_csv: Path | None,
) -> None:
    p = json.loads(pprof_path.read_text(encoding="utf-8"))
    st = p["stringTable"]
    funcs = {str(f["id"]): st[int(f.get("name", 0))] for f in p.get("function", [])}
    maps = {str(m["id"]): st[int(m.get("filename", 0))] for m in p.get("mapping", [])}
    locs = {str(l["id"]): l for l in p.get("location", [])}

    counts: Counter[tuple[str, str]] = Counter()
    weights: Counter[tuple[str, str]] = Counter()
    depths: dict[str, list[int]] = defaultdict(list)
    rows: list[tuple[str, int, int, str, str, str, str]] = []

    for s in p.get("sample", []):
        ids = [str(x) for x in s.get("locationId", [])]
        if not ids:
            continue
        leaf = locs.get(ids[0], {})
        if "onnxruntime_pybind11_state" not in maps.get(str(leaf.get("mappingId", "0")), ""):
            continue
        named = any(
            funcs.get(str(ln.get("functionId", "0")), "")
            for lid in ids
            for ln in locs.get(lid, {}).get("line", [])
        )
        pc = int(leaf.get("address", 0))
        w = int(s.get("value", [0])[0])
        fde = find_fde(pc, fdes, starts)
        st_label = "NAMED" if named else "UNNAMED"
        fde_label = "FDE" if fde else "NO_FDE"

        counts[(st_label, fde_label)] += 1
        weights[(st_label, fde_label)] += w
        depths[st_label].append(len(ids))
        rows.append((f"0x{pc:07x}", w, len(ids), st_label, fde_label, fde, mlas_bucket(pc)))

    print(f"FDEs parsed from readelf: {len(fdes)}")
    print("=== Independent GNU readelf contingency table (all ONNX leaf samples) ===")
    for k in [("UNNAMED", "NO_FDE"), ("UNNAMED", "FDE"), ("NAMED", "FDE"), ("NAMED", "NO_FDE")]:
        print(f"  {k[0]:8s} | {k[1]:6s} : {counts[k]:3d} samples | {weights[k]/1e9:8.3f} s")

    for st_label in ("UNNAMED", "NAMED"):
        if depths[st_label]:
            print(
                f"  {st_label:8s} depth (n={len(depths[st_label])}): "
                f"min={min(depths[st_label])}, max={max(depths[st_label])}"
            )

    if out_csv:
        rows.sort(key=lambda r: -r[1])
        out_csv.parent.mkdir(parents=True, exist_ok=True)
        with out_csv.open("w", newline="", encoding="utf-8") as fh:
            writer = csv.writer(fh)
            writer.writerow(
                ["leaf_pc_hex", "weight_ns", "stack_depth", "status", "fde_status", "fde_range", "mlas_region"]
            )
            writer.writerows(rows)
        print(f"Exported {len(rows)} rows to {out_csv}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--frames", type=Path, required=True, help="Path to readelf --debug-dump=frames-interp output")
    parser.add_argument("--pprof", type=Path, help="Path to raw Pyroscope SelectMergeProfile JSON")
    parser.add_argument("--out-csv", type=Path, help="Optional CSV output path")
    parser.add_argument("--check-addrs", action="store_true", help="Check reference MLAS addresses against FDEs")
    args = parser.parse_args()

    fdes, starts = load_fdes(args.frames)
    if args.check_addrs:
        check_reference_addrs(fdes, starts)
    if args.pprof:
        analyze_pprof(args.pprof, fdes, starts, args.out_csv)


if __name__ == "__main__":
    main()
