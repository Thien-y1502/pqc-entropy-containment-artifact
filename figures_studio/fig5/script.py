from pathlib import Path
import csv
import sys
import numpy as np
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D

from matplotlib.patches import Patch

PAPER_DIR = Path(__file__).resolve().parents[2]
STUDIO_DIR = PAPER_DIR.parent / "_SHARED_Q1_STUDIO_V2"
sys.path.insert(0, str(STUDIO_DIR))

from q1_figure_kit import apply_style, style_axes, export_figure, add_clean_lateral_callout, OI

apply_style(preset="ieee_journal", base_font=9.5, title_font=10.2, tick_font=9.0, legend_font=9.0)

csv_path = PAPER_DIR / "experiments" / "results" / "paired_contrasts.csv"
with csv_path.open("r", encoding="utf-8", newline="") as fh:
    rows = [
        r for r in csv.DictReader(fh)
        if r["recipe"] == "nominal" and r["metric"] == "cpu_time_ns" and r["baseline"] == "A0_SHARED"
    ]
lookup = {(r["implementation"], r["phase"], r["treatment"]): r for r in rows}

groups = [
    ("go-crypto-tls-go1.24.13", "primary", "Go TLS (P)"),
    ("go-crypto-tls-go1.24.13", "replay", "Go TLS (R)"),
    ("rustcrypto-x-wing", "primary", "RustCrypto X-Wing (P)"),
    ("rustcrypto-x-wing", "replay", "RustCrypto X-Wing (R)"),
    ("liboqs-dual-pqc", "primary", "liboqs Dual-PQC (P)"),
    ("liboqs-dual-pqc", "replay", "liboqs Dual-PQC (R)"),
]

fig, ax = plt.subplots(figsize=(7.15, 3.80))
fig.subplots_adjust(left=0.22, right=0.73, top=0.84, bottom=0.18)

y_positions = np.arange(len(groups))[::-1]
offset = 0.16

ax.axvline(1.0, color="#4A4A4A", linestyle="--", linewidth=1.2, zorder=1)
ax.axvspan(0.95, 1.05, color="#F3F5F7", zorder=0)

for idx, (impl, phase, label) in enumerate(groups):
    yc = y_positions[idx]
    for treat, dy, color, marker in [
        ("A3_ROLE_ROUTED", +offset, OI["blue"], "o"),
        ("A4_HEDGED", -offset, OI["vermilion"], "s"),
    ]:
        row = lookup[(impl, phase, treat)]
        med = float(row["median_ratio"])
        lo = float(row["ratio_ci95_low"])
        hi = float(row["ratio_ci95_high"])
        y = yc + dy
        ax.errorbar(
            med, y,
            xerr=[[med - lo], [hi - med]],
            fmt=marker, color=color, ecolor=color,
            markersize=5.8, elinewidth=1.5, capsize=3.5, capthick=1.3,
            zorder=4,
        )
        ax.text(
            1.132, y,
            f"{med:.3f}  [{lo:.3f}, {hi:.3f}]",
            va="center", ha="left", fontsize=8.6,
            color="#1F1F1F", clip_on=False,
        )

    if idx in (1, 3):
        ax.axhline(yc - 0.5, color="#D8DEE4", linewidth=0.9, zorder=1)

ax.set_yticks(y_positions)
ax.set_yticklabels([g[2] for g in groups], fontsize=9.2)
ax.set_ylim(-1.14, len(groups) - 0.35)
ax.set_xlim(0.84, 1.12)
ax.set_xlabel("Paired Block Median Child CPU-Time Ratio vs. A0 Shared Baseline (95% Bootstrap CI)", fontsize=9.5, labelpad=6)
style_axes(ax, grid="major")
ax.yaxis.grid(False)

ax.text(1.132, len(groups) - 0.35, "Ratio  [95% CI]", ha="left", va="bottom",
        fontsize=9.0, fontweight="bold", color="#2C3E50", clip_on=False)

add_clean_lateral_callout(
    ax,
    xy=(0.988, -0.22),
    xytext=(0.942, -0.46),
    text="All 12 CPU-time CIs\ncross parity (1.00)",
    color=OI["blue"],
    side="left",
    shrinkB=5,
    fontsize=8.5,
)

handles = [
    Line2D([0], [0], color=OI["blue"], marker="o", linestyle="-", linewidth=1.5, markersize=5.8, label="A3 Role-Routed / A0"),
    Line2D([0], [0], color=OI["vermilion"], marker="s", linestyle="-", linewidth=1.5, markersize=5.6, label="A4 Context Control / A0"),
    Line2D([0], [0], color="#4A4A4A", linestyle="--", linewidth=1.2, label="Parity (1.00)"),
    Patch(facecolor="#F3F5F7", edgecolor="#CBD5E1", linewidth=0.6, label=r"$\pm 5\%$ parity band"),
]
fig.legend(
    handles=handles,
    loc="upper center",
    bbox_to_anchor=(0.48, 0.975),
    ncol=4,
    frameon=False,
    fontsize=8.6,
    columnspacing=1.1,
)
fig.text(0.48, 0.02, "(P) Primary schedule; (R) Reordered replay schedule.", ha="center", va="bottom", fontsize=8.5, color="#4A4A4A")

out_dir = Path(__file__).resolve().parent
overleaf_pdf = PAPER_DIR / "overleaf_package" / "fig5.pdf"
export_figure(
    fig,
    out_dir=out_dir,
    stem="fig5",
    overleaf_pdf=overleaf_pdf,
    source_csvs=[csv_path],
    preset="ieee_journal",
    dpi=600,
    notes="Nominal child CPU-time paired block median ratios and 95% bootstrap intervals across 40 randomized blocks.",
)
plt.close(fig)
