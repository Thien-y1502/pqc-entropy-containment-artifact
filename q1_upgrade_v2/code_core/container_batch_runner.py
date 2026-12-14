#!/usr/bin/env python3
"""Fail-closed per-process batch runner executed inside pqc24-core-* containers.

Spawns one fresh isolated child process per matched pair (Suite A) or
counterfactual pair (Suite B) and emits canonical JSONL records.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import subprocess
import sys


ARCHITECTURES = [
    "A0_SHARED",
    "A1_LABEL_ONLY",
    "A2_GLOBAL_SPLIT_SHAM",
    "A3_ROLE_ROUTED",
    "A4_HEDGED",
]

RECIPES = [
    "r0_nominal",
    "r1_origin_rollback",
    "r2_origin_and_context_rollback",
    "r3_peer_only_rollback",
    "r4_dual_state_rollback",
]


def canonical_bytes(obj: object) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def run_child(cmd: list[str], timeout: int) -> dict:
    proc = subprocess.run(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
        check=False,
        env={"PATH": os.environ["PATH"], "LC_ALL": "C.UTF-8"},
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"child failed rc={proc.returncode} cmd={cmd!r} stderr={proc.stderr.decode('utf-8', errors='replace')!r}"
        )
    if proc.stderr:
        raise RuntimeError(
            f"child emitted unexpected stderr cmd={cmd!r} stderr={proc.stderr.decode('utf-8', errors='replace')!r}"
        )
    return json.loads(proc.stdout.decode("utf-8"))


def build_suite_a_units(
    implementation: str, pairs: int, anchor_base: int, schedule_seed: int
) -> list[dict]:
    units: list[dict] = []
    for arch in ARCHITECTURES:
        for recipe in RECIPES:
            for pair_id in range(pairs):
                anchor_trial = anchor_base + pair_id * 2
                comparison_trial = anchor_trial + 1
                unit = {
                    "implementation": implementation,
                    "architecture": arch,
                    "recipe": recipe,
                    "pair_id": pair_id,
                    "anchor_trial": anchor_trial,
                    "comparison_trial": comparison_trial,
                }
                unit["unit_id"] = sha256_hex(canonical_bytes(unit))[:20]
                units.append(unit)
    random.Random(schedule_seed).shuffle(units)
    for idx, unit in enumerate(units, 1):
        unit["schedule_index"] = idx
    return units


def build_suite_b_units(implementation: str, pairs: int, anchor_base: int) -> list[dict]:
    units: list[dict] = []
    for suite_name, intervention in [("suite_b_origin", "R_o"), ("suite_b_peer", "R_p")]:
        for arch in ARCHITECTURES:
            for pair_id in range(pairs):
                anchor_trial = anchor_base + pair_id * 2
                comparison_trial = anchor_trial + 1
                unit = {
                    "implementation": implementation,
                    "suite": suite_name,
                    "intervention": intervention,
                    "architecture": arch,
                    "pair_id": pair_id,
                    "anchor_trial": anchor_trial,
                    "comparison_trial": comparison_trial,
                }
                unit["unit_id"] = sha256_hex(canonical_bytes(unit))[:20]
                units.append(unit)
    return units


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", required=True)
    parser.add_argument("--implementation", required=True)
    parser.add_argument("--extra-arg", action="append", default=[])
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--task", choices=["suite_a", "suite_b"], required=True)
    parser.add_argument("--phase", default="primary")
    parser.add_argument("--pairs", type=int, default=8)
    parser.add_argument("--anchor-base", type=int, default=1000)
    parser.add_argument("--schedule-seed", type=int, default=2026121401)
    parser.add_argument("--timeout", type=int, default=60)
    args = parser.parse_args()

    binary = Path(args.binary)
    if not binary.is_file():
        raise FileNotFoundError(f"worker binary not found: {binary}")

    args.output.parent.mkdir(parents=True, exist_ok=True)
    records: list[dict] = []

    if args.task == "suite_a":
        units = build_suite_a_units(
            args.implementation, args.pairs, args.anchor_base, args.schedule_seed
        )
        for unit in units:
            cmd = [
                str(binary),
                *args.extra_arg,
                "--suite", "suite_a",
                "--unit-architecture", unit["architecture"],
                "--unit-recipe", unit["recipe"],
                "--unit-anchor", str(unit["anchor_trial"]),
                "--unit-trial", str(unit["comparison_trial"]),
            ]
            res = run_child(cmd, args.timeout)
            if res["implementation"] != args.implementation:
                raise RuntimeError(
                    f"implementation mismatch: got {res['implementation']} want {args.implementation}"
                )
            if res["architecture"] != unit["architecture"] or res["recipe"] != unit["recipe"]:
                raise RuntimeError(f"unit identity mismatch for {unit['unit_id']}")
            if not res["agreement_ok"]:
                raise RuntimeError(f"agreement_ok=false for {unit['unit_id']}")
            records.append(
                {
                    "phase": args.phase,
                    "unit": unit,
                    "result": res,
                }
            )
    else:
        units = build_suite_b_units(args.implementation, args.pairs, args.anchor_base)
        for unit in units:
            cmd = [
                str(binary),
                *args.extra_arg,
                "--suite", unit["suite"],
                "--unit-architecture", unit["architecture"],
                "--unit-anchor", str(unit["anchor_trial"]),
                "--unit-trial", str(unit["comparison_trial"]),
            ]
            res = run_child(cmd, args.timeout)
            if res["implementation"] != args.implementation:
                raise RuntimeError(
                    f"implementation mismatch: got {res['implementation']} want {args.implementation}"
                )
            if res["architecture"] != unit["architecture"]:
                raise RuntimeError(f"unit identity mismatch for {unit['unit_id']}")
            if not res["agreement_ok"]:
                raise RuntimeError(f"agreement_ok=false for {unit['unit_id']}")
            records.append(
                {
                    "unit": unit,
                    "result": res,
                }
            )

    with args.output.open("wb") as fh:
        for rec in records:
            fh.write(canonical_bytes(rec) + b"\n")
        fh.flush()
        os.fsync(fh.fileno())

    print(
        json.dumps(
            {
                "status": "PASS",
                "task": args.task,
                "phase": args.phase,
                "implementation": args.implementation,
                "records": len(records),
                "output": str(args.output),
            }
        )
    )


if __name__ == "__main__":
    main()
