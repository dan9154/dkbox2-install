#!/usr/bin/env python3
"""Queue narrow Guard status checks for enabled additional DKBOX nodes."""

from __future__ import annotations

import argparse
import json
import pathlib
import subprocess


ROOT = pathlib.Path(__file__).resolve().parents[1]
REGISTRY = ROOT / "scripts/manage-node-registry.py"
JOBS = ROOT / "scripts/manage-node-jobs.py"


def run_json(args: list[str]) -> dict:
    result = subprocess.run(args, capture_output=True, text=True, timeout=15, check=False)
    if result.returncode:
        raise RuntimeError((result.stderr or result.stdout).strip()[:200])
    value = json.loads(result.stdout)
    if not isinstance(value, dict):
        raise ValueError("некорректный ответ реестра нод")
    return value


def enabled_additional_nodes(registry: dict) -> list[str]:
    return [str(item["id"]) for item in registry.get("nodes", [])
            if isinstance(item, dict) and item.get("id") != "primary"
            and item.get("enabled", True)]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    nodes = enabled_additional_nodes(run_json(["python3", str(REGISTRY), "list"]))
    result = {"nodes": nodes, "queued": []}
    if args.apply:
        for node_id in nodes:
            job = run_json(["python3", str(JOBS), "create", "--node", node_id,
                            "--action", "guard-status"])
            result["queued"].append({"node": node_id, "job": job["id"],
                                     "already_waiting": bool(job.get("duplicate"))})
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
