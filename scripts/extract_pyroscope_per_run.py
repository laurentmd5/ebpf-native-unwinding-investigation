#!/usr/bin/env python3
"""
Extraction par run des fonctions dominantes depuis Pyroscope (`SelectMergeStacktraces`).

Utilise les timestamps UTC exacts (`*_run*_load_before.json` -> `*_run*_load_after.json`)
de chaque run de charge pour interroger Pyroscope sur la fenêtre exacte de ce run
(sans mélanger warm-up, repos et autres runs).

Usage :
  python3 scripts/extract_pyroscope_per_run.py <results_dir> \
    --pyroscope-url http://pyroscope_bench:4040 \
    --service ai-inference-bench \
    --scenario S2
"""

from __future__ import annotations

import argparse
import datetime as dt
import glob
import json
import subprocess
import sys
from collections import defaultdict
from pathlib import Path


def iso_to_ms(ts: str) -> int:
    parsed = dt.datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)
    return int(parsed.timestamp() * 1000)


def query_pyroscope(pyroscope_url: str, network: str, profile_type: str, selector: str, start_ms: int, end_ms: int) -> dict:
    payload = json.dumps(
        {
            "profileTypeID": profile_type,
            "labelSelector": selector,
            "start": start_ms,
            "end": end_ms,
        }
    )
    cmd = [
        "docker",
        "run",
        "--rm",
        "--network",
        network,
        "curlimages/curl:8.11.1",
        "-fsS",
        "-X",
        "POST",
        f"{pyroscope_url.rstrip('/')}/querier.v1.QuerierService/SelectMergeStacktraces",
        "-H",
        "Content-Type: application/json",
        "-d",
        payload,
    ]
    out = subprocess.check_output(cmd, text=True)
    return json.loads(out)


def analyze_flamegraph(data: dict) -> tuple[float, list[tuple[str, float, float]]]:
    fl = data.get("flamegraph") or {}
    names = fl.get("names") or []
    total_ns = int(fl.get("total") or 0)
    if total_ns <= 0:
        return 0.0, []

    self_ns: dict[str, int] = defaultdict(int)
    for lvl in fl.get("levels") or []:
        vals = lvl["values"] if isinstance(lvl, dict) else lvl
        for i in range(0, len(vals), 4):
            _, _t, s, nidx = int(vals[i]), int(vals[i + 1]), int(vals[i + 2]), int(vals[i + 3])
            self_ns[names[nidx]] += s

    top = [
        (name, ns / 1e9, (ns * 100.0) / total_ns)
        for name, ns in sorted(self_ns.items(), key=lambda x: -x[1])[:10]
    ]
    return total_ns / 1e9, top


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("results_dir")
    parser.add_argument("--pyroscope-url", default="http://pyroscope_bench:4040")
    parser.add_argument("--network", default="bench-network")
    parser.add_argument("--service", default="ai-inference-bench")
    parser.add_argument("--scenario", default="S2")
    parser.add_argument("--profile-type", default="process_cpu:cpu:nanoseconds:cpu:nanoseconds")
    args = parser.parse_args()

    res_dir = Path(args.results_dir)
    pattern = str(res_dir / f"{args.scenario}_run*_load_before.json")
    before_files = sorted(glob.glob(pattern))
    if not before_files:
        print(f"Aucun fichier trouvé pour {pattern}", file=sys.stderr)
        return 1

    print(f"=== Extraction Pyroscope par run ({args.scenario} | service={args.service}) ===")
    for bf in before_files:
        af = bf.replace("_load_before.json", "_load_after.json")
        df = bf.replace("_load_before.json", "_load_diff.json")
        run_label = Path(bf).name.replace("_load_before.json", "")

        b_json = json.loads(Path(bf).read_text(encoding="utf-8"))
        a_json = json.loads(Path(af).read_text(encoding="utf-8"))
        start_ms = iso_to_ms(b_json["timestamp_utc"])
        end_ms = iso_to_ms(a_json["timestamp_utc"])

        cgroup_cpu_s = None
        if Path(df).exists():
            d_json = json.loads(Path(df).read_text(encoding="utf-8"))
            cgroup_cpu_s = d_json.get("targets", {}).get("ai-inference-bench", {}).get("cpu_usage_sec")

        selector = f'{{service_name="{args.service}"}}'
        data = query_pyroscope(args.pyroscope_url, args.network, args.profile_type, selector, start_ms, end_ms)
        total_s, top = analyze_flamegraph(data)

        ratio_str = f" | ratio vs cgroup CPU ({cgroup_cpu_s:.2f}s) = {(total_s/cgroup_cpu_s)*100:.1f}%" if cgroup_cpu_s else ""
        print(f"\n--- {run_label} ({b_json['timestamp_utc']} -> {a_json['timestamp_utc']}) ---")
        print(f"  CPU flamegraph Pyroscope : {total_s:.2f}s{ratio_str}")
        for name, sec, pct in top:
            print(f"    {sec:6.2f}s ({pct:5.1f}%) | {name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
