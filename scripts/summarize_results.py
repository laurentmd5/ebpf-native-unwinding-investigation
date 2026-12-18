#!/usr/bin/env python3
"""
Agrégateur de résultats du benchmark eBPF Profiler vs py-spy.

Calcule automatiquement à partir d'un ou plusieurs dossiers `results/<timestamp>/` :
  1. Les médianes (min–max) cgroup v2 par scénario, phase (`idle`/`load`) et cible
     (`ai-inference-bench`, `otel_ebpf_bench`, `parent:...`).
  2. Les médianes k6 (P50, P95, P99, taux d'erreur, compteurs HTTP 200/400/other).
  3. Les deltas exacts `after - before` des métriques internes `:8888/metrics`
     (samples exportés, frames natives/Python, erreurs BPF) par phase et par run.

Usage :
  python3 scripts/summarize_results.py results/<S0_dir> results/<S1_dir> results/<S2_dir>
"""

from __future__ import annotations

import csv
import glob
import json
import re
import statistics
import sys
from collections import defaultdict
from pathlib import Path

PROM_METRICS_OF_INTEREST = (
    "otelcol_exporter_sent_profile_samples",
    "otelcol_exporter_send_failed_profile_samples",
    "bpf_native_frames",
    "bpf_python_frames",
    "bpf_native_errors_stack_delta_invalid",
    "bpf_native_errors_wrong_text_section",
    "bpf_native_errors_pc_read",
    "bpf_native_errors_no_vma",
    "bpf_errors_empty_stack",
    "bpf_errors_zero_pc",
)


def parse_prom_file(path: Path) -> dict[str, float]:
    values: dict[str, float] = defaultdict(float)
    if not path.exists():
        return values
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line or line.startswith("#"):
            continue
        m = re.match(r'^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{[^}]*\})?\s+([0-9eE.+\-]+)', line)
        if m:
            name, val = m.group(1), float(m.group(2))
            if name in PROM_METRICS_OF_INTEREST:
                values[name] += val
    return values


def med(vals: list[float]) -> float:
    return statistics.median(vals) if vals else 0.0


def summarize_dir(res_dir: Path) -> None:
    print(f"\n{'=' * 78}")
    print(f"DOSSIER : {res_dir}")
    print(f"{'=' * 78}")

    csv_path = res_dir / "cgroup_metrics.csv"
    if csv_path.exists():
        groups: dict[tuple[str, str, str], list[dict]] = defaultdict(list)
        with csv_path.open(encoding="utf-8") as f:
            for row in csv.DictReader(f):
                groups[(row["scenario"], row["phase"], row["target"])].append(row)

        print("\n--- Cgroup v2 (médiane [min..max]) ---")
        for (scenario, phase, target), rows in sorted(groups.items()):
            cpu = [float(r["cpu_avg_vcpu"]) for r in rows]
            thr_pct = [float(r["throttled_pct"]) for r in rows]
            thr_ms = [float(r["throttled_ms"]) for r in rows]
            rss = [float(r["memory_current_mib"]) for r in rows]
            anon = [float(r["memory_anon_mib"]) for r in rows]
            print(
                f"  {scenario} | {phase:4s} | {target:34s} (n={len(rows)}) | "
                f"vCPU={med(cpu):.4f} [{min(cpu):.4f}..{max(cpu):.4f}] | "
                f"thr={med(thr_pct):.2f}% ({med(thr_ms):.0f}ms) | "
                f"mem_current={med(rss):.1f}MiB (anon={med(anon):.1f}MiB)"
            )

    k6_files = sorted(glob.glob(str(res_dir / "*_run*_k6.json")))
    if k6_files:
        by_scen: dict[str, list[str]] = defaultdict(list)
        for kf in k6_files:
            scen = Path(kf).name.split("_run", 1)[0]
            by_scen[scen].append(kf)

        print("\n--- k6 Latences & Statuts HTTP ---")
        for scen, files in sorted(by_scen.items()):
            p50s, p95s, p99s, errs = [], [], [], []
            tot_200 = tot_400 = tot_other = 0
            for kf in files:
                data = json.loads(Path(kf).read_text(encoding="utf-8"))["metrics"]
                d = data["http_req_duration"]
                s200 = int(data.get("bench_http_status_200", {}).get("count", 0))
                s400 = int(data.get("bench_http_status_400", {}).get("count", 0))
                soth = int(data.get("bench_http_status_other", {}).get("count", 0))
                fail = float(data["http_req_failed"]["value"]) * 100.0
                p50s.append(d["med"])
                p95s.append(d["p(95)"])
                p99s.append(d["p(99)"])
                errs.append(fail)
                tot_200 += s200
                tot_400 += s400
                tot_other += soth
                print(
                    f"  {Path(kf).name}: P50={d['med']:.1f}ms P95={d['p(95)']:.1f}ms "
                    f"P99={d['p(99)']:.1f}ms err={fail:.2f}% (200={s200}, 400={s400}, other={soth})"
                )
            print(
                f"  >> {scen} MÉDIANE (n={len(files)}): P50={med(p50s):.1f}ms "
                f"P95={med(p95s):.1f}ms P99={med(p99s):.1f}ms "
                f"err={med(errs):.2f}% | Total HTTP: 200={tot_200}, 400={tot_400}, other={tot_other}"
            )

    # Deltas exacts des métriques internes OTel eBPF (:8888/metrics) par phase et par run
    prom_befores = sorted(glob.glob(str(res_dir / "*_metrics_before.prom")))
    if prom_befores:
        print("\n--- Deltas exacts :8888/metrics (after - before) ---")
        for bf in prom_befores:
            af = bf.replace("_metrics_before.prom", "_metrics_after.prom")
            if not Path(af).exists():
                continue
            b_vals = parse_prom_file(Path(bf))
            a_vals = parse_prom_file(Path(af))
            label = Path(bf).name.replace("_metrics_before.prom", "")
            deltas = {
                k: int(round(a_vals.get(k, 0.0) - b_vals.get(k, 0.0)))
                for k in PROM_METRICS_OF_INTEREST
                if (k in a_vals or k in b_vals)
            }
            summary_str = ", ".join(f"{k}={v}" for k, v in deltas.items())
            print(f"  {label}: {summary_str}")


def main() -> int:
    if len(sys.argv) < 2:
        print("Usage: summarize_results.py <results_dir1> [results_dir2 ...]", file=sys.stderr)
        return 1
    for arg in sys.argv[1:]:
        summarize_dir(Path(arg))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
