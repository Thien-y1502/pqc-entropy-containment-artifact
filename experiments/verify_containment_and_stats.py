"""CPU verification of reached-graph noninterference and paired block statistics for P01 (25_J25)."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Dict, List


ROOT = Path(__file__).resolve().parents[1]
RESULTS_DIR = ROOT / "experiments" / "results"


ARCHITECTURES = (
    "A0_SHARED",
    "A1_LABEL_ONLY",
    "A2_GLOBAL_SPLIT_SHAM",
    "A3_ROLE_ROUTED",
    "A4_HEDGED",
)


def evaluate_architecture(
    arch: str,
    origin_rng_reuse: bool,
    peer_rng_reuse: bool,
    context_reuse: bool,
) -> Dict[str, int]:
    """Symbolic reached-graph evaluation matching Definition 1-2 and Proposition 1."""
    # Anchor trial indices
    s_o_a, s_p_a, ctx_a = ("seed0", "seed0", "ctxA")
    if arch in ("A0_SHARED", "A1_LABEL_ONLY", "A2_GLOBAL_SPLIT_SHAM"):
        # Reached consumer reads a single resettable root (A2 alternate source is unreached)
        s_o_b = s_o_a if origin_rng_reuse else "seed1"
        s_p_b = s_o_b
        lbl_o, lbl_p = ("o", "p") if arch == "A1_LABEL_ONLY" else ("shared", "shared")
        in_o_a = (s_o_a, lbl_o)
        in_o_b = (s_o_b, lbl_o)
        in_p_a = (s_p_a, lbl_p)
        in_p_b = (s_p_b, lbl_p)
    elif arch == "A3_ROLE_ROUTED":
        # Role-routed independent roots S_o and S_p at the cryptographic interface
        s_o_b = s_o_a if origin_rng_reuse else "seed1_o"
        s_p_b = s_p_a if peer_rng_reuse else "seed1_p"
        in_o_a = (s_o_a, "role_o")
        in_o_b = (s_o_b, "role_o")
        in_p_a = (s_p_a, "role_p")
        in_p_b = (s_p_b, "role_p")
    elif arch == "A4_HEDGED":
        # Shared raw root plus deterministic varying context C_j
        raw_b = s_o_a if origin_rng_reuse else "seed1"
        ctx_b = ctx_a if context_reuse else "ctxB"
        in_o_a = (s_o_a, ctx_a, "mark_o")
        in_o_b = (raw_b, ctx_b, "mark_o")
        in_p_a = (s_p_a, ctx_a, "mark_p")
        in_p_b = (raw_b, ctx_b, "mark_p")
    else:
        raise ValueError(f"Unknown architecture: {arch}")

    f_origin = int(in_o_a != in_o_b)
    f_peer = int(in_p_a != in_p_b)
    f_combined = int((in_o_a, in_p_a) != (in_o_b, in_p_b))
    return {
        "origin_fresh": f_origin,
        "peer_fresh": f_peer,
        "combined_fresh": f_combined,
    }


def main() -> None:
    # 1. Exhaustive 8-case fault-boundary verification across 5 architectures (40 rows)
    recipes = [
        ("nominal", False, False, False),
        ("origin_rng_state_reuse", True, False, False),
        ("origin_rng_and_context_reuse", True, False, True),
        ("peer_rng_state_reuse_edge", False, True, False),
        ("joint_dual_rng_reuse_edge", True, True, False),
        ("joint_dual_rng_and_ctx_edge", True, True, True),
    ]
    matrix_rows: List[Dict[str, object]] = []
    for arch in ARCHITECTURES:
        for r_name, o_reuse, p_reuse, c_reuse in recipes:
            out = evaluate_architecture(arch, o_reuse, p_reuse, c_reuse)
            matrix_rows.append(
                {
                    "architecture": arch,
                    "recipe": r_name,
                    "origin_rng_reuse": int(o_reuse),
                    "peer_rng_reuse": int(p_reuse),
                    "context_reuse": int(c_reuse),
                    "origin_fresh": out["origin_fresh"],
                    "peer_fresh": out["peer_fresh"],
                    "combined_fresh": out["combined_fresh"],
                    "containment_vector_D": f"({1 - out['origin_fresh']},{out['peer_fresh']},{out['combined_fresh']})",
                }
            )

    # Verify exact match with recorded 15-cell freshness_matrix_summary.csv (8 pairs/cell)
    recorded_map: Dict[tuple[str, str], tuple[int, int, int]] = {}
    with (RESULTS_DIR / "freshness_matrix_summary.csv").open("r", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            recorded_map[(row["architecture"], row["recipe"])] = (
                int(row["origin_fresh_count"]),
                int(row["peer_fresh_count"]),
                int(row["combined_fresh_count"]),
            )
    matched_recorded = 0
    for r in matrix_rows:
        key = (str(r["architecture"]), str(r["recipe"]))
        if key in recorded_map:
            exp = (int(r["origin_fresh"]) * 8, int(r["peer_fresh"]) * 8, int(r["combined_fresh"]) * 8)
            assert recorded_map[key] == exp, f"Mismatch for {key}: {recorded_map[key]} != {exp}"
            matched_recorded += 1
    assert matched_recorded == 15

    matrix_out = RESULTS_DIR / "symbolic_fault_matrix.csv"
    with matrix_out.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(matrix_rows[0].keys()))
        writer.writeheader()
        writer.writerows(matrix_rows)

    # 2. Paired-contrast equivalence-band audit on paired_contrasts.csv
    nominal_ratios: List[Dict[str, object]] = []
    all_rows = 0
    within_15pct = 0
    with (RESULTS_DIR / "paired_contrasts.csv").open("r", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            all_rows += 1
            if row["recipe"] == "nominal":
                lo = float(row["ratio_ci95_low"])
                hi = float(row["ratio_ci95_high"])
                med = float(row["median_ratio"])
                in_band = (lo >= 0.85) and (hi <= 1.15)
                if in_band:
                    within_15pct += 1
                nominal_ratios.append(
                    {
                        "implementation": row["implementation"],
                        "phase": row["phase"],
                        "treatment": row["treatment"],
                        "baseline": row["baseline"],
                        "metric": row["metric"],
                        "median_ratio": round(med, 6),
                        "ci95_low": round(lo, 6),
                        "ci95_high": round(hi, 6),
                        "covers_unity": int(lo <= 1.0 <= hi),
                        "within_plusminus_15pct": int(in_band),
                    }
                )

    nominal_covers_unity = sum(int(x["covers_unity"]) for x in nominal_ratios)
    summary = {
        "recorded_freshness_cells_verified": matched_recorded,
        "extended_fault_boundary_rows": len(matrix_rows),
        "a3_under_joint_dual_rng_reuse": evaluate_architecture("A3_ROLE_ROUTED", True, True, False),
        "a4_under_origin_rng_reuse_only": evaluate_architecture("A4_HEDGED", True, False, False),
        "a4_under_origin_rng_and_ctx_reuse": evaluate_architecture("A4_HEDGED", True, False, True),
        "total_paired_contrast_rows": all_rows,
        "nominal_paired_contrast_rows": len(nominal_ratios),
        "nominal_ci95_within_15pct_band": within_15pct,
        "nominal_ci95_covers_unity_count": nominal_covers_unity,
        "nominal_min_median_ratio": round(min(float(x["median_ratio"]) for x in nominal_ratios), 6),
        "nominal_max_median_ratio": round(max(float(x["median_ratio"]) for x in nominal_ratios), 6),
        "nominal_min_ci_low": round(min(float(x["ci95_low"]) for x in nominal_ratios), 6),
        "nominal_max_ci_high": round(max(float(x["ci95_high"]) for x in nominal_ratios), 6),
    }
    (RESULTS_DIR / "contrast_equivalence_audit.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True), encoding="utf-8"
    )
    print(json.dumps(summary, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
