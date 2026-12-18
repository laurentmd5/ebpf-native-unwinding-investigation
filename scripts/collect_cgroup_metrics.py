#!/usr/bin/env python3
"""
Collecteur de métriques cgroup v2 pour les conteneurs Docker ET leur cgroup parent.

Permet de mesurer sans biais (`docker stats` évité) :
  - CPU usage exact (usage_usec, user_usec, system_usec)
  - CPU throttling (nr_periods, nr_throttled, throttled_usec)
  - Quota effectif (cpu.max)
  - Mémoire (memory.current, memory.stat[anon], memory.stat[file])
  - État du cgroup parent (pour détecter toute limite ou throttling imposé au-dessus)

Usage :
  python3 collect_cgroup_metrics.py snapshot <out.json> <container1> [container2 ...]
  python3 collect_cgroup_metrics.py diff <before.json> <after.json> <out.json> [--csv <results.csv> --scenario S0 --phase load --run 1]
"""

from __future__ import annotations

import argparse
import csv
import json
import subprocess
import time
from pathlib import Path


def get_container_pid(container_name: str) -> int | None:
    try:
        out = subprocess.check_output(
            ["docker", "inspect", "-f", "{{.State.Pid}}", container_name],
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
        pid = int(out)
        return pid if pid > 0 else None
    except Exception:
        return None


def resolve_cgroup_v2_path(pid: int) -> Path | None:
    cg_file = Path(f"/proc/{pid}/cgroup")
    if not cg_file.exists():
        return None
    for line in cg_file.read_text(encoding="utf-8").splitlines():
        # Format cgroup v2 : 0::/system.slice/docker-<id>.scope
        parts = line.split(":", 2)
        if len(parts) == 3 and parts[0] == "0":
            rel = parts[2].lstrip("/")
            return Path("/sys/fs/cgroup") / rel
    return None


def parse_kv_file(path: Path) -> dict[str, int]:
    data: dict[str, int] = {}
    if not path.exists():
        return data
    for line in path.read_text(encoding="utf-8").splitlines():
        parts = line.split()
        if len(parts) >= 2:
            try:
                data[parts[0]] = int(parts[1])
            except ValueError:
                pass
    return data


def read_cgroup_metrics(cg_path: Path) -> dict:
    cpu_stat = parse_kv_file(cg_path / "cpu.stat")
    mem_stat = parse_kv_file(cg_path / "memory.stat")
    cpu_max = (cg_path / "cpu.max").read_text(encoding="utf-8").strip() if (cg_path / "cpu.max").exists() else None
    mem_current = (
        int((cg_path / "memory.current").read_text(encoding="utf-8").strip())
        if (cg_path / "memory.current").exists()
        else None
    )
    return {
        "cgroup_path": str(cg_path),
        "cpu_max": cpu_max,
        "usage_usec": cpu_stat.get("usage_usec", 0),
        "user_usec": cpu_stat.get("user_usec", 0),
        "system_usec": cpu_stat.get("system_usec", 0),
        "nr_periods": cpu_stat.get("nr_periods", 0),
        "nr_throttled": cpu_stat.get("nr_throttled", 0),
        "throttled_usec": cpu_stat.get("throttled_usec", 0),
        "memory_current_bytes": mem_current,
        "memory_anon_bytes": mem_stat.get("anon"),
        "memory_file_bytes": mem_stat.get("file"),
    }


def cmd_snapshot(args: argparse.Namespace) -> int:
    snap: dict = {
        "timestamp_monotonic": time.monotonic(),
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "targets": {},
        "parents": {},
    }
    seen_parents: set[Path] = set()
    for name in args.containers:
        pid = get_container_pid(name)
        if pid is None:
            snap["targets"][name] = {"present": False}
            continue
        cg_path = resolve_cgroup_v2_path(pid)
        if cg_path is None or not cg_path.exists():
            snap["targets"][name] = {"present": False, "pid": pid, "error": "cgroup v2 introuvable"}
            continue
        snap["targets"][name] = {"present": True, "pid": pid, **read_cgroup_metrics(cg_path)}
        parent = cg_path.parent
        if parent != Path("/sys/fs/cgroup") and parent not in seen_parents:
            seen_parents.add(parent)
            snap["parents"][str(parent)] = read_cgroup_metrics(parent)

    Path(args.output).write_text(json.dumps(snap, indent=2), encoding="utf-8")
    return 0


def compute_delta(before: dict, after: dict, wall_sec: float) -> dict:
    d_usage = after["usage_usec"] - before["usage_usec"]
    d_user = after["user_usec"] - before["user_usec"]
    d_sys = after["system_usec"] - before["system_usec"]
    d_periods = after["nr_periods"] - before["nr_periods"]
    d_throttled = after["nr_throttled"] - before["nr_throttled"]
    d_throttled_usec = after["throttled_usec"] - before["throttled_usec"]
    return {
        "cgroup_path": after.get("cgroup_path"),
        "cpu_max": after.get("cpu_max"),
        "wall_sec": round(wall_sec, 3),
        "cpu_usage_sec": round(d_usage / 1_000_000, 4),
        "cpu_user_sec": round(d_user / 1_000_000, 4),
        "cpu_system_sec": round(d_sys / 1_000_000, 4),
        "cpu_avg_vcpu": round((d_usage / 1_000_000) / wall_sec, 4) if wall_sec > 0 else 0.0,
        "nr_periods_delta": d_periods,
        "nr_throttled_delta": d_throttled,
        "throttled_pct": round((d_throttled / d_periods) * 100, 2) if d_periods > 0 else 0.0,
        "throttled_ms": round(d_throttled_usec / 1_000, 2),
        "memory_current_mib": round((after["memory_current_bytes"] or 0) / (1024 * 1024), 2),
        "memory_anon_mib": round((after["memory_anon_bytes"] or 0) / (1024 * 1024), 2),
    }


def cmd_diff(args: argparse.Namespace) -> int:
    before = json.loads(Path(args.before).read_text(encoding="utf-8"))
    after = json.loads(Path(args.after).read_text(encoding="utf-8"))
    wall_sec = after["timestamp_monotonic"] - before["timestamp_monotonic"]

    diff_out: dict = {
        "scenario": args.scenario,
        "phase": args.phase,
        "run": args.run,
        "wall_sec": round(wall_sec, 3),
        "targets": {},
        "parents": {},
    }

    for name, a_val in after.get("targets", {}).items():
        b_val = before.get("targets", {}).get(name)
        if b_val and b_val.get("present") and a_val.get("present"):
            diff_out["targets"][name] = compute_delta(b_val, a_val, wall_sec)
        else:
            diff_out["targets"][name] = {"present": False}

    for p_path, a_val in after.get("parents", {}).items():
        b_val = before.get("parents", {}).get(p_path)
        if b_val:
            diff_out["parents"][p_path] = compute_delta(b_val, a_val, wall_sec)

    Path(args.output).write_text(json.dumps(diff_out, indent=2), encoding="utf-8")

    if args.csv:
        csv_path = Path(args.csv)
        write_header = not csv_path.exists()
        fieldnames = [
            "scenario",
            "phase",
            "run",
            "target",
            "wall_sec",
            "cpu_max",
            "cpu_usage_sec",
            "cpu_user_sec",
            "cpu_system_sec",
            "cpu_avg_vcpu",
            "nr_periods_delta",
            "nr_throttled_delta",
            "throttled_pct",
            "throttled_ms",
            "memory_current_mib",
            "memory_anon_mib",
        ]
        with csv_path.open("a", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            if write_header:
                writer.writeheader()
            for name, metrics in diff_out["targets"].items():
                if not metrics.get("cgroup_path"):
                    continue
                writer.writerow(
                    {
                        "scenario": args.scenario,
                        "phase": args.phase,
                        "run": args.run,
                        "target": name,
                        **{k: metrics[k] for k in fieldnames if k in metrics},
                    }
                )
            for p_path, metrics in diff_out["parents"].items():
                writer.writerow(
                    {
                        "scenario": args.scenario,
                        "phase": args.phase,
                        "run": args.run,
                        "target": f"parent:{p_path}",
                        **{k: metrics[k] for k in fieldnames if k in metrics},
                    }
                )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_snap = sub.add_parser("snapshot")
    p_snap.add_argument("output")
    p_snap.add_argument("containers", nargs="+")

    p_diff = sub.add_parser("diff")
    p_diff.add_argument("before")
    p_diff.add_argument("after")
    p_diff.add_argument("output")
    p_diff.add_argument("--csv", default=None)
    p_diff.add_argument("--scenario", default="unknown")
    p_diff.add_argument("--phase", default="unknown")
    p_diff.add_argument("--run", type=int, default=1)

    args = parser.parse_args()
    if args.cmd == "snapshot":
        return cmd_snapshot(args)
    return cmd_diff(args)


if __name__ == "__main__":
    raise SystemExit(main())
