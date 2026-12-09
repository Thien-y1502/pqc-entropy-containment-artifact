from pathlib import Path
import csv
import sys
import numpy as np
import matplotlib.pyplot as plt
from matplotlib.colors import ListedColormap
from matplotlib.patches import Patch, Rectangle

PAPER_DIR = Path(__file__).resolve().parents[2]
STUDIO_DIR = PAPER_DIR.parent / "_SHARED_Q1_STUDIO_V2"
sys.path.insert(0, str(STUDIO_DIR))

from q1_figure_kit import apply_style, export_figure, OI

apply_style(preset="ieee_journal", base_font=9.5, title_font=10.2, tick_font=9.0, legend_font=9.0)

csv_path = PAPER_DIR / "experiments" / "results" / "freshness_matrix_summary.csv"
with csv_path.open("r", encoding="utf-8", newline="") as fh:
    rows = list(csv.DictReader(fh))
lookup = {(r["architecture"], r["recipe"]): r for r in rows}

arch_order = [
    ("A0_SHARED", "A0: Shared"),
    ("A1_LABEL_ONLY", "A1: Labeled"),
    ("A2_GLOBAL_SPLIT_SHAM", "A2: Unreached"),
    ("A3_ROLE_ROUTED", "A3: Role-Routed"),
    ("A4_HEDGED", "A4: Context"),
]
rec_order = [
    ("nominal", "Nominal\n"),
    ("origin_rng_state_reuse", "Reset\n($R$)"),
    ("origin_rng_and_context_reuse", "Joint\n($R+C$)"),
]

panels = [
    ("origin_fresh_count", "(a) ML-KEM Origin $F^{(o)}$"),
    ("peer_fresh_count", "(b) Peer Component $F^{(p)}$"),
    ("combined_fresh_count", "(c) Combined Artifact $F^{(h)}$"),
]

# Soft colorblind-safe Okabe-Ito two-state palette (0/8 = light vermilion tint, 8/8 = light green tint)
cmap = ListedColormap(["#FBE5D8", "#DDF3EC"])

fig, axes = plt.subplots(1, 3, figsize=(7.25, 3.05), sharey=True)
fig.subplots_adjust(left=0.145, right=0.985, top=0.80, bottom=0.20, wspace=0.14)

for idx, (col, ptitle) in enumerate(panels):
    ax = axes[idx]
    mat = np.zeros((len(arch_order), len(rec_order)), dtype=float)
    for r_i, (a_key, _) in enumerate(arch_order):
        for c_i, (rec_key, _) in enumerate(rec_order):
            val = int(lookup[(a_key, rec_key)][col])
            mat[r_i, c_i] = 1.0 if val == 8 else 0.0

    ax.imshow(mat, cmap=cmap, vmin=0.0, vmax=1.0, aspect="auto")

    # Crisp cell borders
    for r_i in range(len(arch_order)):
        for c_i in range(len(rec_order)):
            is_fresh = mat[r_i, c_i] > 0.5
            txt_color = "#104E3B" if is_fresh else "#8A3400"
            lbl = "8/8" if is_fresh else "0/8"
            ax.text(
                c_i, r_i, lbl,
                ha="center", va="center",
                fontsize=9.6, fontweight="bold", color=txt_color,
            )
            rect = Rectangle((c_i - 0.5, r_i - 0.5), 1.0, 1.0, fill=False, edgecolor="white", linewidth=1.6)
            ax.add_patch(rect)

    # Highlight A3 row with crisp dark-blue frame to draw immediate scientific contrast
    a3_rect = Rectangle((-0.48, 3 - 0.48), 2.96, 0.96, fill=False, edgecolor=OI["blue"], linewidth=1.7)
    ax.add_patch(a3_rect)

    ax.set_title(ptitle, pad=7, fontweight="bold", fontsize=9.8, color="#1A1A1A")
    ax.set_xticks(range(len(rec_order)))
    ax.set_xticklabels([x[1] for x in rec_order], fontsize=8.8)
    ax.set_yticks(range(len(arch_order)))
    if idx == 0:
        ax.set_yticklabels([x[1] for x in arch_order], fontsize=9.0, fontweight="bold")
    ax.tick_params(length=0)
    for spine in ax.spines.values():
        spine.set_visible(True)
        spine.set_edgecolor("#4D4D4D")
        spine.set_linewidth(0.8)

legend_handles = [
    Patch(facecolor="#DDF3EC", edgecolor="#104E3B", linewidth=0.9, label="Fresh digests (8/8 pairs)"),
    Patch(facecolor="#FBE5D8", edgecolor="#8A3400", linewidth=0.9, label="Repeated digests (0/8 pairs)"),
    Patch(facecolor="none", edgecolor=OI["blue"], linewidth=1.6, label="A3 containment target (0, 8, 8)"),
]
fig.legend(
    handles=legend_handles,
    loc="upper center",
    bbox_to_anchor=(0.56, 0.975),
    ncol=3,
    frameon=False,
    fontsize=8.8,
    columnspacing=1.3,
    handlelength=1.6,
)

fig.text(
    0.56, 0.025,
    "Identical 15-cell counts across Go TLS, RustCrypto X-Wing, and liboqs dual-PQC (Primary & Replay, 720 comparisons).",
    ha="center", va="bottom", fontsize=8.6, color="#4A4A4A",
)

out_dir = Path(__file__).resolve().parent
overleaf_pdf = PAPER_DIR / "overleaf_package" / "fig3.pdf"
export_figure(
    fig,
    out_dir=out_dir,
    stem="fig3",
    overleaf_pdf=overleaf_pdf,
    source_csvs=[csv_path],
    preset="ieee_journal",
    dpi=600,
    notes="5x3 artifact-freshness decision matrix across Go TLS, RustCrypto X-Wing, and liboqs dual-PQC.",
)
plt.close(fig)
