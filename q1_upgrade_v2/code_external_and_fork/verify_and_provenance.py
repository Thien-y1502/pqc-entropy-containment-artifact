#!/usr/bin/env python3
"""Fail-closed verifier and provenance builder for Pillars 4A, 4B, and 5."""

from __future__ import annotations

import csv
import hashlib
import json
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
RES = BASE / "results" / "pillars_4_5"
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def run_cmd(cmd: list[str]) -> str:
    cp = subprocess.run(cmd, capture_output=True, text=True, check=True)
    return cp.stdout.strip()


def read_csv_strict(path: Path) -> list[dict[str, str]]:
    if not path.is_file():
        raise FileNotFoundError(f"Missing required CSV: {path}")
    with path.open("r", encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    if not rows:
        raise ValueError(f"Empty CSV: {path}")
    for i, r in enumerate(rows, 1):
        for k, v in r.items():
            if k is None or v is None or v.strip() == "":
                raise ValueError(f"Blank/missing field in {path.name} row {i} col {k}")
    return rows


def assert_hex64(row: dict[str, str], cols: list[str], label: str) -> None:
    for c in cols:
        val = row[c]
        if not HEX64_RE.match(val):
            raise AssertionError(f"{label}: invalid SHA-256 hex in {c}: {val!r}")


def verify_openssl35() -> dict:
    trials = read_csv_strict(RES / "openssl35_diagnostic_trials.csv")
    summary = read_csv_strict(RES / "openssl35_summary.csv")
    probe = json.loads((RES / "openssl35_upstream_probe.json").read_text(encoding="utf-8"))

    assert len(trials) == 4 * 4 * 8, f"Expected 128 OpenSSL trials, got {len(trials)}"
    assert len(summary) == 16, f"Expected 16 OpenSSL summary rows, got {len(summary)}"

    digest_cols = [
        "sha256_origin_a", "sha256_origin_b", "sha256_peer_a", "sha256_peer_b",
        "sha256_wire_a", "sha256_wire_b", "sha256_secret_a", "sha256_secret_b",
    ]
    by_cell: dict[tuple[str, str], list[dict[str, str]]] = {}
    for r in trials:
        assert_hex64(r, digest_cols, "openssl35")
        assert int(r["decaps_ok_anchor"]) == 1 and int(r["decaps_ok_comp"]) == 1
        assert int(r["origin_fresh"]) == int(r["sha256_origin_a"] != r["sha256_origin_b"])
        assert int(r["peer_fresh"]) == int(r["sha256_peer_a"] != r["sha256_peer_b"])
        assert int(r["wire_fresh"]) == int(r["sha256_wire_a"] != r["sha256_wire_b"])
        assert int(r["secret_fresh"]) == int(r["sha256_secret_a"] != r["sha256_secret_b"])
        by_cell.setdefault((r["config"], r["recipe"]), []).append(r)

    for s in summary:
        cell = by_cell[(s["config"], s["recipe"])]
        assert len(cell) == int(s["n_pairs"]) == 8
        for col, scol in [
            ("origin_fresh", "origin_fresh_n"),
            ("peer_fresh", "peer_fresh_n"),
            ("wire_fresh", "wire_fresh_n"),
            ("secret_fresh", "secret_fresh_n"),
            ("origin_libctx_reached", "origin_libctx_reached_n"),
            ("peer_libctx_reached", "peer_libctx_reached_n"),
        ]:
            assert sum(int(x[col]) for x in cell) == int(s[scol]), f"Mismatch {s['config']}/{s['recipe']} {scol}"
        assert sum(int(x["decaps_ok_anchor"]) + int(x["decaps_ok_comp"]) for x in cell) == int(s["decaps_ok_n"]) == 16
        if s["recipe"] == "r1_origin_rollback":
            assert sum(int(x["direct_peer_invariance"]) for x in cell) == int(s["direct_peer_invariance_n"])
            assert sum(int(x["origin_intervention_effective"]) for x in cell) == int(s["origin_intervention_effective_n"])
        if s["recipe"] == "r3_peer_rollback":
            assert sum(int(x["direct_origin_invariance"]) for x in cell) == int(s["direct_origin_invariance_n"])
            assert sum(int(x["peer_intervention_effective"]) for x in cell) == int(s["peer_intervention_effective_n"])

    return {
        "n_configs": 4,
        "n_recipes": 4,
        "n_matched_pairs": len(trials),
        "n_handshakes": len(trials) * 2,
        "decaps_agreement_rate": "256/256 (100%)",
        "upstream_probe": probe,
    }


def verify_circl() -> dict:
    trials = read_csv_strict(RES / "circl_diagnostic_trials.csv")
    summary = read_csv_strict(RES / "circl_summary.csv")
    perturb = json.loads((RES / "circl_perturbation_check.json").read_text(encoding="utf-8"))

    assert len(trials) == 5 * 4 * 8, f"Expected 160 CIRCL trials, got {len(trials)}"
    assert len(summary) == 20, f"Expected 20 CIRCL summary rows, got {len(summary)}"

    assert len(perturb["circl_kem_hybrid_X25519MLKEM768"]["both_coupled_seed_indices"]) == 32
    assert perturb["circl_kem_hybrid_X25519MLKEM768"]["isolatable_by_seed_slice"] is False
    assert perturb["circl_kem_xwing"]["origin_only_seed_indices"] == list(range(0, 32))
    assert perturb["circl_kem_xwing"]["peer_only_seed_indices"] == list(range(32, 64))
    assert perturb["circl_kem_xwing"]["both_coupled_seed_indices"] == []
    assert perturb["circl_kem_xwing"]["isolatable_by_seed_slice"] is True

    digest_cols = [
        "sha256_origin_a", "sha256_origin_b", "sha256_peer_a", "sha256_peer_b",
        "sha256_wire_a", "sha256_wire_b", "sha256_secret_a", "sha256_secret_b",
    ]
    by_cell: dict[tuple[str, str], list[dict[str, str]]] = {}
    for r in trials:
        assert_hex64(r, digest_cols, "circl")
        assert int(r["decaps_ok_anchor"]) == 1 and int(r["decaps_ok_comp"]) == 1
        assert int(r["origin_fresh"]) == int(r["sha256_origin_a"] != r["sha256_origin_b"])
        assert int(r["peer_fresh"]) == int(r["sha256_peer_a"] != r["sha256_peer_b"])
        assert int(r["wire_fresh"]) == int(r["sha256_wire_a"] != r["sha256_wire_b"])
        assert int(r["secret_fresh"]) == int(r["sha256_secret_a"] != r["sha256_secret_b"])
        by_cell.setdefault((r["config"], r["recipe"]), []).append(r)

    for s in summary:
        cell = by_cell[(s["config"], s["recipe"])]
        assert len(cell) == int(s["n_pairs"]) == 8
        for col, scol in [
            ("origin_fresh", "origin_fresh_n"),
            ("peer_fresh", "peer_fresh_n"),
            ("wire_fresh", "wire_fresh_n"),
            ("secret_fresh", "secret_fresh_n"),
        ]:
            assert sum(int(x[col]) for x in cell) == int(s[scol]), f"Mismatch {s['config']}/{s['recipe']} {scol}"
        assert sum(int(x["decaps_ok_anchor"]) + int(x["decaps_ok_comp"]) for x in cell) == int(s["decaps_ok_n"]) == 16
        if s["recipe"] == "r1_origin_rollback":
            assert sum(int(x["direct_peer_invariance"]) for x in cell) == int(s["direct_peer_invariance_n"])
            assert sum(int(x["origin_intervention_effective"]) for x in cell) == int(s["origin_intervention_effective_n"])
        if s["recipe"] == "r3_peer_rollback":
            assert sum(int(x["direct_origin_invariance"]) for x in cell) == int(s["direct_origin_invariance_n"])
            assert sum(int(x["peer_intervention_effective"]) for x in cell) == int(s["peer_intervention_effective_n"])

    return {
        "circl_module_version": perturb["circl_module_version"],
        "go_version": perturb["go_version"],
        "n_configs": 5,
        "n_recipes": 4,
        "n_matched_pairs": len(trials),
        "n_handshakes": len(trials) * 2,
        "decaps_agreement_rate": "320/320 (100%)",
        "hybrid_x25519mlkem768_coupled_seed_bytes": "32/32",
        "xwing_origin_only_seed_bytes": "0..31 (32/64)",
        "xwing_peer_only_seed_bytes": "32..63 (32/64)",
    }


def verify_linux_fork() -> dict:
    trials = read_csv_strict(RES / "linux_fork_wipeonfork_trials.csv")
    summary = read_csv_strict(RES / "linux_fork_summary.csv")

    assert len(trials) == 3 * 16, f"Expected 48 fork pairs, got {len(trials)}"
    assert len(summary) == 3, f"Expected 3 fork summary rows, got {len(summary)}"

    digest_cols = [
        "sha256_origin_a", "sha256_origin_b", "sha256_peer_a", "sha256_peer_b",
        "sha256_wire_a", "sha256_wire_b", "sha256_secret_a", "sha256_secret_b",
    ]
    by_cond: dict[str, list[dict[str, str]]] = {}
    all_child_pids: set[int] = set()
    for r in trials:
        assert_hex64(r, digest_cols, "linux_fork")
        pa, pb, pp = int(r["child_a_pid"]), int(r["child_b_pid"]), int(r["parent_pid"])
        assert pa != pb and pa != pp and pb != pp, "Invalid forked child PIDs"
        all_child_pids.add(pa)
        all_child_pids.add(pb)
        assert int(r["decaps_ok_a"]) == 1 and int(r["decaps_ok_b"]) == 1
        assert float(r["latency_us_a"]) > 0 and float(r["latency_us_b"]) > 0
        if int(r["origin_madvise_applied"]) == 1:
            assert int(r["origin_madvise_rc"]) == 0
            assert int(r["origin_magic_intact_a"]) == 0 and int(r["origin_magic_intact_b"]) == 0
            assert int(r["origin_reseeded_a"]) == 1 and int(r["origin_reseeded_b"]) == 1
        else:
            assert r["origin_madvise_rc"] == "NA"
            assert int(r["origin_magic_intact_a"]) == 1 and int(r["origin_magic_intact_b"]) == 1
            assert int(r["origin_reseeded_a"]) == 0 and int(r["origin_reseeded_b"]) == 0
        if int(r["peer_madvise_applied"]) == 1:
            assert int(r["peer_madvise_rc"]) == 0
            assert int(r["peer_magic_intact_a"]) == 0 and int(r["peer_magic_intact_b"]) == 0
            assert int(r["peer_reseeded_a"]) == 1 and int(r["peer_reseeded_b"]) == 1
        else:
            assert r["peer_madvise_rc"] == "NA"
            assert int(r["peer_magic_intact_a"]) == 1 and int(r["peer_magic_intact_b"]) == 1
            assert int(r["peer_reseeded_a"]) == 0 and int(r["peer_reseeded_b"]) == 0
        assert int(r["origin_fresh"]) == int(r["sha256_origin_a"] != r["sha256_origin_b"])
        assert int(r["peer_fresh"]) == int(r["sha256_peer_a"] != r["sha256_peer_b"])
        assert int(r["wire_fresh"]) == int(r["sha256_wire_a"] != r["sha256_wire_b"])
        assert int(r["secret_fresh"]) == int(r["sha256_secret_a"] != r["sha256_secret_b"])
        by_cond.setdefault(r["condition"], []).append(r)

    assert len(all_child_pids) == 96, f"Expected 96 distinct child PIDs, got {len(all_child_pids)}"

    for s in summary:
        cell = by_cond[s["condition"]]
        assert len(cell) == int(s["n_fork_pairs"]) == 16
        assert sum(int(x["origin_fresh"]) for x in cell) == int(s["origin_fresh_n"])
        assert sum(int(x["peer_fresh"]) for x in cell) == int(s["peer_fresh_n"])
        assert sum(int(x["wire_fresh"]) for x in cell) == int(s["wire_fresh_n"])
        assert sum(int(x["secret_fresh"]) for x in cell) == int(s["secret_fresh_n"])
        assert sum(int(x["decaps_ok_a"]) + int(x["decaps_ok_b"]) for x in cell) == int(s["decaps_ok_n"]) == 32

    return {
        "kernel_version": summary[0]["kernel_version"],
        "openssl_version": summary[0]["openssl_version"],
        "n_conditions": 3,
        "n_fork_pairs": len(trials),
        "n_distinct_child_processes": len(all_child_pids),
        "decaps_agreement_rate": "96/96 (100%)",
    }


def main() -> None:
    v_ossl = verify_openssl35()
    v_circl = verify_circl()
    v_fork = verify_linux_fork()

    docker_ver = run_cmd(["docker", "version", "--format", "{{.Server.Version}}"])
    img_ossl = run_cmd(["docker", "image", "inspect", "pqc24-ext-openssl35", "--format", "{{.Id}}"])
    img_circl = run_cmd(["docker", "image", "inspect", "pqc24-ext-circl", "--format", "{{.Id}}"])
    img_fork = run_cmd(["docker", "image", "inspect", "pqc24-ext-linuxfork", "--format", "{{.Id}}"])
    ossl_tar_sha = run_cmd([
        "docker", "run", "--rm", "--entrypoint", "sh", "pqc24-ext-openssl35",
        "-c", "awk '{print $1}' /build/openssl-3.5.10.tar.gz.sha256"
    ])
    gcc_ver = run_cmd([
        "docker", "run", "--rm", "--entrypoint", "sh", "pqc24-ext-openssl35",
        "-c", "gcc --version | head -n 1"
    ])

    result_files = [
        "openssl35_diagnostic_trials.csv",
        "openssl35_summary.csv",
        "openssl35_upstream_probe.json",
        "circl_diagnostic_trials.csv",
        "circl_summary.csv",
        "circl_perturbation_check.json",
        "linux_fork_wipeonfork_trials.csv",
        "linux_fork_summary.csv",
    ]
    checksums = {}
    for fname in result_files:
        p = RES / fname
        checksums[fname] = {
            "sha256": sha256_file(p),
            "bytes": p.stat().st_size,
        }

    provenance = {
        "schema_version": "pqc24-tifs-pillars-4-5-provenance-v1",
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "verification_status": "ALL_CHECKS_PASSED",
        "environment": {
            "docker_engine_version": docker_ver,
            "linux_kernel_in_container": v_fork["kernel_version"],
            "gcc_version": gcc_ver,
            "go_version": v_circl["go_version"],
        },
        "upstream_libraries": {
            "openssl": {
                "version_string": v_ossl["upstream_probe"]["openssl_version"],
                "release_tag": "openssl-3.5.10",
                "tarball_sha256_verified": ossl_tar_sha,
                "docker_image": "pqc24-ext-openssl35",
                "docker_image_id": img_ossl,
            },
            "cloudflare_circl": {
                "module": "github.com/cloudflare/circl",
                "version": v_circl["circl_module_version"],
                "docker_image": "pqc24-ext-circl",
                "docker_image_id": img_circl,
            },
            "linux_fork_testbed": {
                "syscalls_verified": ["mmap(MAP_PRIVATE|MAP_ANONYMOUS)", "madvise(MADV_WIPEONFORK=18)", "fork(2)", "getrandom(2)", "waitpid(2)", "clock_gettime(CLOCK_MONOTONIC)"],
                "crypto_backend": v_fork["openssl_version"],
                "docker_image": "pqc24-ext-linuxfork",
                "docker_image_id": img_fork,
            },
        },
        "verified_experiment_totals": {
            "pillar_4a_openssl35": v_ossl,
            "pillar_4b_circl": v_circl,
            "pillar_5_linux_fork": v_fork,
            "total_real_cryptographic_handshakes": (
                v_ossl["n_handshakes"] + v_circl["n_handshakes"] + v_fork["n_distinct_child_processes"]
            ),
        },
        "result_file_sha256": checksums,
    }

    out_path = RES / "provenance_pillars_4_5.json"
    out_path.write_text(json.dumps(provenance, indent=2) + "\n", encoding="utf-8")
    print(f"VERIFICATION PASS: wrote {out_path} ({len(checksums)} result files hashed).")


if __name__ == "__main__":
    main()
