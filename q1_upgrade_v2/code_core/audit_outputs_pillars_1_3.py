#!/usr/bin/env python3
"""Independent adversarial verification audit for Pillars 1-3 outputs."""

from __future__ import annotations

import csv
import hashlib
import json
from pathlib import Path
import re


ROOT = Path(__file__).resolve().parent.parent
RES = ROOT / "results" / "pillars_1_3"
BASE_COST = ROOT / "results" / "baseline_cost"
HEX64 = re.compile(r"^[0-9a-f]{64}$")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def load_csv(path: Path) -> list[dict[str, str]]:
    with path.open("r", encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    if not rows:
        raise AssertionError(f"Empty CSV: {path}")
    for i, r in enumerate(rows):
        for k, v in r.items():
            if v is None or v == "":
                raise AssertionError(f"Blank cell in {path.name} row {i} col {k}")
    return rows


def main() -> None:
    prim = load_csv(RES / "suite_a_full_matrix_primary.csv")
    repl = load_csv(RES / "suite_a_full_matrix_replay.csv")
    cell = load_csv(RES / "suite_a_cell_summary.csv")
    sb = load_csv(RES / "suite_b_counterfactual_noninterference.csv")
    sbs = load_csv(RES / "suite_b_summary.csv")
    roles = json.loads((RES / "go_role_perturbation_verification.json").read_text(encoding="utf-8"))
    prov = json.loads((RES / "provenance_pillars_1_3.json").read_text(encoding="utf-8"))

    assert len(prim) == 800, f"primary len={len(prim)}"
    assert len(repl) == 800, f"replay len={len(repl)}"
    assert len(cell) == 100, f"cell summary len={len(cell)}"
    assert len(sb) == 320, f"suite_b len={len(sb)}"
    assert len(sbs) == 40, f"suite_b summary len={len(sbs)}"

    # Verify every SHA-256 digest column and recompute booleans independently
    digest_cols_a = [
        "anchor_origin_output_sha256", "comp_origin_output_sha256",
        "anchor_peer_output_sha256", "comp_peer_output_sha256",
        "anchor_wire_output_sha256", "comp_wire_output_sha256",
        "anchor_secret_output_sha256", "comp_secret_output_sha256",
        "anchor_origin_input_sha256", "comp_origin_input_sha256",
        "anchor_peer_input_sha256", "comp_peer_input_sha256",
    ]
    for label, rows in [("primary", prim), ("replay", repl)]:
        for r in rows:
            for col in digest_cols_a:
                assert HEX64.match(r[col]), f"Bad hex in {label} {r['unit_id']} {col}: {r[col]}"
            assert r["agreement_ok"] == "1"
            assert r["expectation_match"] == "1"
            assert int(r["origin_fresh"]) == int(r["anchor_origin_output_sha256"] != r["comp_origin_output_sha256"])
            assert int(r["peer_fresh"]) == int(r["anchor_peer_output_sha256"] != r["comp_peer_output_sha256"])
            assert int(r["wire_fresh"]) == int(r["anchor_wire_output_sha256"] != r["comp_wire_output_sha256"])
            assert int(r["secret_fresh"]) == int(r["anchor_secret_output_sha256"] != r["comp_secret_output_sha256"])

    # Verify all 8 pairs inside each cell have 8 distinct anchor digests (distinct anchor states!)
    by_cell: dict[tuple[str, str, str], list[dict[str, str]]] = {}
    for r in prim:
        by_cell.setdefault((r["implementation"], r["architecture"], r["recipe"]), []).append(r)
    assert len(by_cell) == 100
    for key, rows in by_cell.items():
        assert len(rows) == 8
        assert len({r["anchor_origin_output_sha256"] for r in rows}) == 8, f"duplicate anchor origin in {key}"
        assert len({r["anchor_peer_output_sha256"] for r in rows}) == 8, f"duplicate anchor peer in {key}"
        assert len({r["anchor_secret_output_sha256"] for r in rows}) == 8, f"duplicate anchor secret in {key}"

    # Verify primary vs replay exact parity
    pmap = {r["unit_id"]: r for r in prim}
    rmap = {r["unit_id"]: r for r in repl}
    assert set(pmap) == set(rmap)
    sched_diff = 0
    for uid, pr in pmap.items():
        rr = rmap[uid]
        if pr["schedule_index"] != rr["schedule_index"]:
            sched_diff += 1
        for col in digest_cols_a + ["origin_fresh", "peer_fresh", "wire_fresh", "secret_fresh", "agreement_ok"]:
            assert pr[col] == rr[col], f"Replay mismatch {uid} {col}"
    assert sched_diff > 700, f"Expected permuted schedule, only {sched_diff}/800 positions differed"

    # Verify Suite B recomputation and Eq. (15) exact characterization
    digest_cols_b = [
        "baseline_origin_input_sha256", "cf_origin_input_sha256",
        "baseline_peer_input_sha256", "cf_peer_input_sha256",
        "baseline_origin_output_sha256", "cf_origin_output_sha256",
        "baseline_peer_output_sha256", "cf_peer_output_sha256",
    ]
    for r in sb:
        for col in digest_cols_b:
            assert HEX64.match(r[col]), f"Bad hex in suite_b {r['unit_id']} {col}"
        assert r["agreement_ok"] == "1"
        assert int(r["peer_input_exact_match"]) == int(r["baseline_peer_input_sha256"] == r["cf_peer_input_sha256"])
        assert int(r["peer_output_exact_match"]) == int(r["baseline_peer_output_sha256"] == r["cf_peer_output_sha256"])
        assert int(r["origin_actually_changed"]) == int(r["baseline_origin_output_sha256"] != r["cf_origin_output_sha256"])
        assert int(r["origin_input_exact_match"]) == int(r["baseline_origin_input_sha256"] == r["cf_origin_input_sha256"])
        assert int(r["origin_output_exact_match"]) == int(r["baseline_origin_output_sha256"] == r["cf_origin_output_sha256"])
        assert int(r["peer_actually_changed"]) == int(r["baseline_peer_output_sha256"] != r["cf_peer_output_sha256"])
        is_a3 = r["architecture"] == "A3_ROLE_ROUTED"
        if r["intervention"] == "R_o":
            assert r["origin_actually_changed"] == "1"
            assert (r["peer_input_exact_match"] == "1" and r["peer_output_exact_match"] == "1") == is_a3
        else:
            assert r["peer_actually_changed"] == "1"
            assert (r["origin_input_exact_match"] == "1" and r["origin_output_exact_match"] == "1") == is_a3

    # Verify provenance hashes match disk bit-for-bit
    for name, expected_sha in prov["output_sha256"].items():
        actual_sha = sha256_file(RES / name)
        assert actual_sha == expected_sha, f"SHA-256 mismatch for {name}"
    for name, expected_sha in prov["baseline_cost_sha256"].items():
        actual_sha = sha256_file(BASE_COST / name)
        assert actual_sha == expected_sha, f"Baseline cost SHA-256 mismatch for {name}"

    assert roles["status"] == "PASS"
    assert roles["go_client_stock_vs_v2_wire_parity"]["bit_identical_wire_matches"] == 200
    assert roles["stock_go124_server_bypass_audit"]["mlkem_bypasses_config_rand"] is True

    print(
        json.dumps(
            {
                "audit_status": "ALL_CHECKS_PASSED",
                "suite_a_primary_rows": len(prim),
                "suite_a_replay_rows": len(repl),
                "replay_schedule_positions_changed": sched_diff,
                "suite_a_distinct_anchors_per_cell": "8/8 across all 100 cells",
                "suite_b_rows": len(sb),
                "provenance_sha256_verified": len(prov["output_sha256"]),
                "baseline_cost_sha256_verified": len(prov["baseline_cost_sha256"]),
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
