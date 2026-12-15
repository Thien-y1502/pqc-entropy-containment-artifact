import csv
from pathlib import Path
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch

OUT = Path(r"C:\Users\OS\.gemini\antigravity\brain\58d6cf52-baa6-4b4e-a796-1c5f2c1f4505\pilot_figures_preview")
OUT.mkdir(parents=True, exist_ok=True)

C = {
    "ink": "#1A1F2B",
    "slate": "#475569",
    "muted": "#94A3B8",
    "grid": "#E2E8F0",
    "navy": "#1D4E89",
    "navy_lt": "#EDF4FA",
    "teal": "#1B7A68",
    "teal_lt": "#ECF7F4",
    "brick": "#B84336",
    "brick_lt": "#FCEFEC",
    "amber": "#B4690E",
    "amber_lt": "#FEF6EB",
    "gray_bg": "#F8FAFC",
}

plt.rcParams.update({
    "font.family": "serif",
    "font.serif": ["STIXGeneral", "Times New Roman", "DejaVu Serif"],
    "mathtext.fontset": "stix",
    "font.size": 9.5,
    "axes.titlesize": 9.6,
    "axes.titleweight": "bold",
    "axes.labelsize": 9.0,
    "xtick.labelsize": 8.4,
    "ytick.labelsize": 8.4,
    "legend.fontsize": 8.1,
    "pdf.fonttype": 42,
    "ps.fonttype": 42,
    "axes.edgecolor": "#334155",
    "axes.linewidth": 0.8,
})

def box(ax, x, y, w, h, fc="white", ec=C["ink"], lw=0.85, ls="-", r=0.04, z=3):
    p = FancyBboxPatch((x, y), w, h, boxstyle=f"round,pad=0.0,rounding_size={r}",
                       facecolor=fc, edgecolor=ec, linewidth=lw, linestyle=ls, zorder=z)
    ax.add_patch(p)
    return p

def arrow(ax, p1, p2, color=C["ink"], lw=1.0, ls="-", z=5):
    a = FancyArrowPatch(p1, p2, arrowstyle="-|>,head_length=4.5,head_width=2.4",
                        color=color, lw=lw, linestyle=ls, shrinkA=0, shrinkB=0, zorder=z)
    ax.add_patch(a)

def ortho(ax, pts, color=C["ink"], lw=1.0, ls="-", z=5):
    if len(pts) > 2:
        ax.plot([p[0] for p in pts[:-1]], [p[1] for p in pts[:-1]], color=color, lw=lw, ls=ls, zorder=z)
    arrow(ax, pts[-2], pts[-1], color=color, lw=lw, ls=ls, z=z)


def build_p24_fig1():
    p_fork = Path(r"D:\AI_WORK\Fix_paper\UPGRADE_FIRM_Q1_202612\24_PQC_Entropy_Containment_TIFS\results\pillars_4_5\linux_fork_summary.csv")
    rows = {r["condition"]: r for r in csv.DictReader(p_fork.open(encoding="utf-8"))}
    s1 = rows["S1_Both_Unprotected_Clone"]
    s2 = rows["S2_Peer_WipeOnFork_Protected"]
    s1_o, s1_p, s1_s = int(s1["origin_fresh_n"]), int(s1["peer_fresh_n"]), int(s1["secret_fresh_n"])
    s2_o, s2_p, s2_s = int(s2["origin_fresh_n"]), int(s2["peer_fresh_n"]), int(s2["secret_fresh_n"])
    s1_lat, s2_lat = float(s1["mean_child_latency_us"]), float(s2["mean_child_latency_us"])

    W, H = 7.16, 3.88
    fig = plt.figure(figsize=(W, H), facecolor="white")
    ax = fig.add_axes([0.0, 0.0, 1.0, 1.0])
    ax.set_xlim(0, W)
    ax.set_ylim(0, H)
    ax.axis("off")

    # Timeline axis (t0 -> t4) aligned cleanly with boxes
    ax.plot([0.18, 6.94], [3.52, 3.52], color=C["slate"], lw=1.1, zorder=2)
    arrow(ax, (6.80, 3.52), (7.02, 3.52), color=C["slate"], lw=1.1)
    stages = [
        (0.68, r"$t_0$: State Init"),
        (1.88, r"$t_1$: Rollback / $\mathrm{fork}(2)$"),
        (3.12, r"$t_2$: RNG Read"),
        (4.32, r"$t_3$: TLS 1.3 / HKDF"),
        (6.15, r"$t_4$: Measured Freshness"),
    ]
    for sx, lbl in stages:
        ax.plot([sx, sx], [3.46, 3.58], color=C["ink"], lw=1.1, zorder=4)
        ax.text(sx, 3.70, lbl, ha="center", va="center", fontsize=8.6, fontweight="bold", color=C["ink"])

    # Vertical intervention line at t1
    ax.plot([1.88, 1.88], [0.60, 3.42], color=C["brick"], lw=1.0, ls="--", alpha=0.6, zorder=1)

    # ---- LANE A (TOP) ----
    box(ax, 0.12, 2.06, 6.92, 1.28, fc=C["gray_bg"], ec="#CBD5E1", lw=0.85, r=0.05, z=1)
    ax.text(0.22, 3.19, "(a) Shared Root (A0–A2) / Unprotected OS fork(2) Clone (S1) — Fault Propagates Across Components",
            ha="left", va="center", fontsize=8.6, fontweight="bold", color=C["brick"])

    box(ax, 0.22, 2.20, 0.94, 0.82, fc="white", ec=C["slate"], lw=0.85)
    ax.text(0.69, 2.76, "Single Root", ha="center", va="center", fontsize=8.3, fontweight="bold", color=C["ink"])
    ax.text(0.69, 2.47, r"$S$ (4 KiB)" + "\nno page wipe", ha="center", va="center", fontsize=7.8, color=C["slate"])

    box(ax, 1.36, 2.20, 1.04, 0.82, fc=C["brick_lt"], ec=C["brick"], lw=0.9)
    ax.text(1.88, 2.76, "State Cloned", ha="center", va="center", fontsize=8.3, fontweight="bold", color=C["brick"])
    ax.text(1.88, 2.47, r"$S^a = S^b = S^\star$" + "\n32/32 intact", ha="center", va="center", fontsize=7.8, color=C["ink"])

    box(ax, 2.60, 2.20, 1.04, 0.82, fc="white", ec=C["slate"], lw=0.85)
    ax.text(3.12, 2.76, "Coupled Reads", ha="center", va="center", fontsize=8.3, fontweight="bold", color=C["ink"])
    ax.text(3.12, 2.47, r"$I_o^a = I_o^b$" + "\n" + r"$I_p^a = I_p^b$", ha="center", va="center", fontsize=7.9, color=C["brick"])

    box(ax, 3.84, 2.20, 0.98, 0.82, fc="white", ec=C["slate"], lw=0.85)
    ax.text(4.33, 2.76, "Key Exchange", ha="center", va="center", fontsize=8.3, fontweight="bold", color=C["ink"])
    ax.text(4.33, 2.47, "ML-KEM + X25519\n" + r"$K^a = K^b$", ha="center", va="center", fontsize=7.6, color=C["brick"])

    arrow(ax, (1.16, 2.61), (1.36, 2.61), color=C["slate"])
    arrow(ax, (2.40, 2.61), (2.60, 2.61), color=C["brick"])
    arrow(ax, (3.64, 2.61), (3.84, 2.61), color=C["brick"])
    arrow(ax, (4.82, 2.61), (5.06, 2.61), color=C["brick"])

    # Clean padded box around embedded bar chart for Lane A
    ax_a = fig.add_axes([5.54/W, 2.26/H, 1.38/W, 0.70/H])
    ax_a.set_facecolor("white")
    ys = np.arange(3)
    ax_a.barh(ys, [s1_o/16*100, s1_p/16*100, s1_s/16*100], height=0.56, color=C["brick"], edgecolor=C["ink"], lw=0.5)
    ax_a.set_xlim(0, 122)
    ax_a.set_yticks(ys)
    ax_a.set_yticklabels(["Origin", "Peer", "Secret"], fontsize=7.6)
    ax_a.set_xticks([0, 100])
    ax_a.set_xticklabels(["0%", "100%"], fontsize=7.2)
    ax_a.invert_yaxis()
    ax_a.spines["top"].set_visible(False)
    ax_a.spines["right"].set_visible(False)
    for y_i, v_raw in zip(ys, [s1_o, s1_p, s1_s]):
        ax_a.text(5, y_i, f"{v_raw}/16 (repeat)", va="center", ha="left", fontsize=7.2, fontweight="bold", color=C["brick"])
    ax_a.set_title(f"S1 Fresh ({s1_lat:.0f} " + r"$\mu$s)", fontsize=7.6, pad=2, color=C["brick"])

    # ---- LANE B (BOTTOM) ----
    box(ax, 0.12, 0.64, 6.92, 1.30, fc=C["teal_lt"], ec=C["teal"], lw=0.9, r=0.05, z=1)
    ax.text(0.22, 1.79, "(b) Reached Role Split (A3) / Peer MADV_WIPEONFORK (S2) — Origin Fault Contained at Peer & Secret",
            ha="left", va="center", fontsize=8.6, fontweight="bold", color=C["teal"])

    box(ax, 0.22, 0.78, 0.94, 0.84, fc="white", ec=C["teal"], lw=0.85)
    ax.text(0.69, 1.36, "Split Roots", ha="center", va="center", fontsize=8.3, fontweight="bold", color=C["ink"])
    ax.text(0.69, 1.05, r"$S_o$: standard" + "\n" + r"$S_p$: wipe-on-fork", ha="center", va="center", fontsize=7.6, color=C["teal"])

    box(ax, 1.36, 0.78, 1.04, 0.84, fc="white", ec=C["teal"], lw=0.9)
    ax.text(1.88, 1.36, "Kernel Wipe", ha="center", va="center", fontsize=8.3, fontweight="bold", color=C["teal"])
    ax.text(1.88, 1.05, r"$S_o \to S_o^\star$ (cloned)" + "\n" + r"$S_p \to 0 \to$ reseed", ha="center", va="center", fontsize=7.6, color=C["ink"])

    box(ax, 2.60, 0.78, 1.04, 0.84, fc="white", ec=C["teal"], lw=0.85)
    ax.text(3.12, 1.36, "Isolated Reads", ha="center", va="center", fontsize=8.3, fontweight="bold", color=C["ink"])
    ax.text(3.12, 1.05, r"$I_o^a = I_o^b$ (hit)" + "\n" + r"$I_p(\mathcal{R}_o) = I_p$", ha="center", va="center", fontsize=7.7, color=C["teal"])

    box(ax, 3.84, 0.78, 0.98, 0.84, fc="white", ec=C["teal"], lw=0.85)
    ax.text(4.33, 1.36, "Key Exchange", ha="center", va="center", fontsize=8.3, fontweight="bold", color=C["ink"])
    ax.text(4.33, 1.05, r"$Y_p^a \neq Y_p^b$" + "\n" + r"$K^a \neq K^b$ (100%)", ha="center", va="center", fontsize=7.7, color=C["teal"])

    arrow(ax, (1.16, 1.20), (1.36, 1.20), color=C["teal"])
    arrow(ax, (2.40, 1.20), (2.60, 1.20), color=C["teal"])
    arrow(ax, (3.64, 1.20), (3.84, 1.20), color=C["teal"])
    arrow(ax, (4.82, 1.20), (5.06, 1.20), color=C["teal"])

    ax_b = fig.add_axes([5.54/W, 0.84/H, 1.38/W, 0.70/H])
    ax_b.set_facecolor("white")
    ax_b.barh(ys, [s2_o/16*100, s2_p/16*100, s2_s/16*100], height=0.56, color=[C["brick"], C["teal"], C["navy"]], edgecolor=C["ink"], lw=0.5)
    ax_b.set_xlim(0, 132)
    ax_b.set_yticks(ys)
    ax_b.set_yticklabels(["Origin", "Peer", "Secret"], fontsize=7.6)
    ax_b.set_xticks([0, 100])
    ax_b.set_xticklabels(["0%", "100%"], fontsize=7.2)
    ax_b.invert_yaxis()
    ax_b.spines["top"].set_visible(False)
    ax_b.spines["right"].set_visible(False)
    for y_i, v_raw, col in zip(ys, [s2_o, s2_p, s2_s], [C["brick"], C["teal"], C["navy"]]):
        x_txt = 6 if v_raw == 0 else 103
        ax_b.text(x_txt, y_i, f"{v_raw}/16", va="center", ha="left", fontsize=7.2, fontweight="bold", color=col)
    ax_b.set_title(f"S2 Fresh ({s2_lat:.0f} " + r"$\mu$s)", fontsize=7.6, pad=2, color=C["teal"])

    # Clean bottom summary strip (fits strictly inside [0.12, 7.04] with wide margin)
    box(ax, 0.12, 0.08, 6.92, 0.44, fc="white", ec="#CBD5E1", lw=0.8, r=0.04, z=2)
    ax.text(3.58, 0.30,
            "Audited Stacks: Go 1.24.13 TLS 1.3 (Client & Server + EKM)  ·  RustCrypto X-Wing 0.1.1  ·  liboqs 0.16.0  ·  OpenSSL 3.5.10  ·  CIRCL 1.6.5",
            ha="center", va="center", fontsize=7.3, color=C["slate"])

    fig.savefig(OUT / "pilot_24_fig1.pdf", format="pdf")
    fig.savefig(OUT / "pilot_24_fig1.png", format="png", dpi=220)
    plt.close(fig)


def build_p24_fig2():
    W, H = 7.16, 3.40
    fig = plt.figure(figsize=(W, H), facecolor="white")

    # Left panel (a): Pure mathematical data-flow graph (no icons)
    ax_l = fig.add_axes([0.01, 0.03, 0.49, 0.93])
    ax_l.set_xlim(0, 3.60)
    ax_l.set_ylim(0, 3.16)
    ax_l.axis("off")
    ax_l.text(0.05, 3.04, "(a) Entropy-State Dependency Topologies (A0–A4)", ha="left", va="center",
              fontsize=9.1, fontweight="bold", color=C["ink"])

    rows_y = [2.56, 1.99, 1.42, 0.82, 0.23]
    labels = [
        ("A0", "Shared root", C["slate"], "white"),
        ("A1", "Labels only", C["slate"], "white"),
        ("A2", "Unreached split", C["slate"], "white"),
        ("A3", "Reached split", C["teal"], C["teal_lt"]),
        ("A4", "Context-hedged", C["amber"], C["amber_lt"]),
    ]
    for y, (aid, desc, ec, bg) in zip(rows_y, labels):
        box(ax_l, 0.04, y - 0.18, 3.50, 0.46, fc=bg, ec=ec, lw=0.8, r=0.04, z=1)
        ax_l.text(0.14, y + 0.10, aid, ha="left", va="center", fontsize=8.5, fontweight="bold", color=ec)
        ax_l.text(0.14, y - 0.07, desc, ha="left", va="center", fontsize=7.5, color=C["slate"])

    # A0
    box(ax_l, 1.15, 2.46, 0.46, 0.24, fc=C["brick_lt"], ec=C["brick"], lw=0.8)
    ax_l.text(1.38, 2.58, r"$S$", ha="center", va="center", fontsize=8.3, fontweight="bold", color=C["brick"])
    box(ax_l, 2.86, 2.60, 0.58, 0.18, fc="white", ec=C["ink"], lw=0.7)
    ax_l.text(3.15, 2.69, r"Origin $c_o$", ha="center", va="center", fontsize=7.3)
    box(ax_l, 2.86, 2.40, 0.58, 0.18, fc="white", ec=C["ink"], lw=0.7)
    ax_l.text(3.15, 2.49, r"Peer $c_p$", ha="center", va="center", fontsize=7.3)
    ortho(ax_l, [(1.61, 2.58), (2.20, 2.58), (2.20, 2.69), (2.86, 2.69)], color=C["brick"], lw=0.95)
    ortho(ax_l, [(2.20, 2.58), (2.20, 2.49), (2.86, 2.49)], color=C["brick"], lw=0.95)

    # A1
    box(ax_l, 1.15, 1.89, 0.46, 0.24, fc=C["brick_lt"], ec=C["brick"], lw=0.8)
    ax_l.text(1.38, 2.01, r"$S$", ha="center", va="center", fontsize=8.3, fontweight="bold", color=C["brick"])
    box(ax_l, 1.92, 2.03, 0.72, 0.18, fc="white", ec=C["slate"], lw=0.7)
    ax_l.text(2.28, 2.12, r"$G(S,\ell_o)$", ha="center", va="center", fontsize=7.3)
    box(ax_l, 1.92, 1.83, 0.72, 0.18, fc="white", ec=C["slate"], lw=0.7)
    ax_l.text(2.28, 1.92, r"$G(S,\ell_p)$", ha="center", va="center", fontsize=7.3)
    box(ax_l, 2.86, 2.03, 0.58, 0.18, fc="white", ec=C["ink"], lw=0.7)
    ax_l.text(3.15, 2.12, r"Origin $c_o$", ha="center", va="center", fontsize=7.3)
    box(ax_l, 2.86, 1.83, 0.58, 0.18, fc="white", ec=C["ink"], lw=0.7)
    ax_l.text(3.15, 1.92, r"Peer $c_p$", ha="center", va="center", fontsize=7.3)
    ortho(ax_l, [(1.61, 2.01), (1.76, 2.01), (1.76, 2.12), (1.92, 2.12)], color=C["brick"], lw=0.9)
    ortho(ax_l, [(1.76, 2.01), (1.76, 1.92), (1.92, 1.92)], color=C["brick"], lw=0.9)
    arrow(ax_l, (2.64, 2.12), (2.86, 2.12), color=C["brick"], lw=0.9)
    arrow(ax_l, (2.64, 1.92), (2.86, 1.92), color=C["brick"], lw=0.9)

    # A2
    box(ax_l, 1.15, 1.46, 0.46, 0.18, fc=C["brick_lt"], ec=C["brick"], lw=0.8)
    ax_l.text(1.38, 1.55, r"$S$", ha="center", va="center", fontsize=8.0, fontweight="bold", color=C["brick"])
    box(ax_l, 1.15, 1.26, 0.46, 0.17, fc="white", ec=C["muted"], lw=0.75, ls="--")
    ax_l.text(1.38, 1.345, r"$S'$", ha="center", va="center", fontsize=7.8, color=C["muted"])
    ax_l.plot([1.61, 2.12], [1.345, 1.345], color=C["muted"], lw=0.85, ls="--")
    ax_l.text(2.18, 1.345, r"$\times$ unreached", ha="left", va="center", fontsize=7.1, color=C["muted"])
    box(ax_l, 2.86, 1.47, 0.58, 0.17, fc="white", ec=C["ink"], lw=0.7)
    ax_l.text(3.15, 1.555, r"Origin $c_o$", ha="center", va="center", fontsize=7.3)
    box(ax_l, 2.86, 1.27, 0.58, 0.17, fc="white", ec=C["ink"], lw=0.7)
    ax_l.text(3.15, 1.355, r"Peer $c_p$", ha="center", va="center", fontsize=7.3)
    arrow(ax_l, (1.61, 1.555), (2.86, 1.555), color=C["brick"], lw=0.9)
    ortho(ax_l, [(2.73, 1.555), (2.73, 1.355), (2.86, 1.355)], color=C["brick"], lw=0.9)

    # A3
    box(ax_l, 1.15, 0.87, 0.46, 0.18, fc=C["brick_lt"], ec=C["brick"], lw=0.8)
    ax_l.text(1.38, 0.96, r"$S_o$", ha="center", va="center", fontsize=8.0, fontweight="bold", color=C["brick"])
    box(ax_l, 1.15, 0.66, 0.46, 0.18, fc="white", ec=C["teal"], lw=0.9)
    ax_l.text(1.38, 0.75, r"$S_p$", ha="center", va="center", fontsize=8.0, fontweight="bold", color=C["teal"])
    box(ax_l, 2.86, 0.87, 0.58, 0.18, fc="white", ec=C["ink"], lw=0.7)
    ax_l.text(3.15, 0.96, r"Origin $c_o$", ha="center", va="center", fontsize=7.3)
    box(ax_l, 2.86, 0.66, 0.58, 0.18, fc="white", ec=C["teal"], lw=0.85)
    ax_l.text(3.15, 0.75, r"Peer $c_p$", ha="center", va="center", fontsize=7.3, fontweight="bold", color=C["teal"])
    arrow(ax_l, (1.61, 0.96), (2.86, 0.96), color=C["brick"], lw=0.95)
    arrow(ax_l, (1.61, 0.75), (2.86, 0.75), color=C["teal"], lw=1.1)
    ax_l.text(2.24, 0.81, "disjoint", ha="center", va="bottom", fontsize=7.1, color=C["teal"], fontweight="bold")

    # A4
    box(ax_l, 1.15, 0.28, 0.46, 0.17, fc=C["brick_lt"], ec=C["brick"], lw=0.8)
    ax_l.text(1.38, 0.365, r"$S$", ha="center", va="center", fontsize=7.9, fontweight="bold", color=C["brick"])
    box(ax_l, 1.15, 0.08, 0.46, 0.17, fc="white", ec=C["amber"], lw=0.8)
    ax_l.text(1.38, 0.165, r"$C_t$", ha="center", va="center", fontsize=7.9, fontweight="bold", color=C["amber"])
    box(ax_l, 1.84, 0.13, 0.80, 0.26, fc="white", ec=C["amber"], lw=0.8)
    ax_l.text(2.24, 0.26, r"$\mathrm{HMAC}(S,C_t)$", ha="center", va="center", fontsize=7.2, color=C["ink"])
    box(ax_l, 2.86, 0.28, 0.58, 0.17, fc="white", ec=C["ink"], lw=0.7)
    ax_l.text(3.15, 0.365, r"Origin $c_o$", ha="center", va="center", fontsize=7.3)
    box(ax_l, 2.86, 0.08, 0.58, 0.17, fc="white", ec=C["ink"], lw=0.7)
    ax_l.text(3.15, 0.165, r"Peer $c_p$", ha="center", va="center", fontsize=7.3)
    ortho(ax_l, [(1.61, 0.365), (1.72, 0.365), (1.72, 0.30), (1.84, 0.30)], color=C["brick"], lw=0.85)
    ortho(ax_l, [(1.61, 0.165), (1.72, 0.165), (1.72, 0.22), (1.84, 0.22)], color=C["amber"], lw=0.85)
    ortho(ax_l, [(2.64, 0.29), (2.75, 0.29), (2.75, 0.365), (2.86, 0.365)], color=C["amber"], lw=0.85)
    ortho(ax_l, [(2.64, 0.23), (2.75, 0.23), (2.75, 0.165), (2.86, 0.165)], color=C["amber"], lw=0.85)

    # Right panel (b): Cleanly separated title -> legend -> bar chart (ZERO overlap!)
    fig.text(0.515, 0.925, "(b) Pairwise Freshness vs. Direct Noninterference", ha="left", va="center",
             fontsize=9.1, fontweight="bold", color=C["ink"])
    ax_r = fig.add_axes([0.655, 0.16, 0.325, 0.58])
    cats = ["A0–A2\n(Shared / Sham)", "CIRCL Hybrid\nSHAKE256 (Trap)", "A4 Context\nHedged (Trap)", "A3 Reached\nRole Split"]
    y = np.arange(len(cats))
    h = 0.35
    pairwise = [0, 8, 8, 8]
    direct   = [0, 0, 0, 8]

    ax_r.barh(y - h/2, pairwise, height=h, color=C["amber"], alpha=0.85, edgecolor=C["ink"], lw=0.6, label=r"Pairwise Freshness ($Y_p^a \neq Y_p^b$)")
    ax_r.barh(y + h/2, direct,   height=h, color=C["teal"],  alpha=0.95, edgecolor=C["ink"], lw=0.6, label=r"Direct Noninterf. ($Y_p(\mathcal{R}_o) = Y_p$)")
    ax_r.set_yticks(y)
    ax_r.set_yticklabels(cats, fontsize=7.9)
    ax_r.invert_yaxis()
    ax_r.set_xlim(0, 11.2)
    ax_r.set_xticks([0, 4, 8])
    ax_r.set_xticklabels(["0/8", "4/8", "8/8"], fontsize=8.0)
    ax_r.set_xlabel("Pairs Passing Under Origin Rollback", fontsize=8.2)
    ax_r.spines["top"].set_visible(False)
    ax_r.spines["right"].set_visible(False)
    ax_r.grid(axis="x", linestyle=":", color=C["grid"], zorder=0)
    ax_r.set_axisbelow(True)

    for yi, pv, dv in zip(y, pairwise, direct):
        ptxt = f"{pv}/8" + (" (FP)" if yi == 1 else (" (ctx)" if yi == 2 else ""))
        dtxt = f"{dv}/8" + (" PASS" if dv == 8 else " FAIL")
        ax_r.text(pv + 0.25, yi - h/2, ptxt, va="center", ha="left", fontsize=7.3,
                  color=C["amber"] if pv == 8 and dv == 0 else C["ink"], fontweight="bold")
        ax_r.text(dv + 0.25, yi + h/2, dtxt, va="center", ha="left", fontsize=7.3,
                  color=C["teal"] if dv == 8 else C["brick"], fontweight="bold")

    ax_r.legend(loc="lower center", bbox_to_anchor=(0.32, 1.03), ncol=1, frameon=True,
                facecolor="white", edgecolor="#CBD5E1", fontsize=7.5)

    fig.savefig(OUT / "pilot_24_fig2.pdf", format="pdf")
    fig.savefig(OUT / "pilot_24_fig2.png", format="png", dpi=220)
    plt.close(fig)


def build_p02_fig1():
    p_tr = Path(r"D:\AI_WORK\Fix_paper\UPGRADE_FIRM_Q1_202612\02_ORAN_Traffic_Steering\results\real_5g_r2d1_trace.csv")
    p_sum = Path(r"D:\AI_WORK\Fix_paper\UPGRADE_FIRM_Q1_202612\02_ORAN_Traffic_Steering\results\real_5g_summary.csv")
    tr = list(csv.DictReader(p_tr.open(encoding="utf-8")))
    sm = {r["method"]: r for r in csv.DictReader(p_sum.open(encoding="utf-8"))}

    t_s = np.array([float(r["time_s"]) for r in tr])
    dem = np.array([float(r["demand_mbps"]) for r in tr])
    cap = np.array([float(r["cap_total_mbps"]) for r in tr])

    W, H = 7.16, 3.15
    fig = plt.figure(figsize=(W, H), facecolor="white")
    ax = fig.add_axes([0.0, 0.0, 1.0, 1.0])
    ax.set_xlim(0, W)
    ax.set_ylim(0, H)
    ax.axis("off")

    ax.text(1.05, 2.98, "(a) Real 5G Input Trace", ha="center", va="center", fontsize=9.1, fontweight="bold", color=C["ink"])
    ax.text(3.58, 2.98, "(b) Uncertainty-Aware Steering Model Process", ha="center", va="center", fontsize=9.1, fontweight="bold", color=C["navy"])
    ax.text(6.05, 2.98, "(c) Real 5G Outcome (32 Routes)", ha="center", va="center", fontsize=9.1, fontweight="bold", color=C["teal"])

    ax_in = fig.add_axes([0.068, 0.22, 0.220, 0.63])
    ax_in.plot(t_s, dem, color=C["navy"], lw=1.1, label=r"$D_t$")
    ax_in.plot(t_s, cap, color=C["brick"], lw=1.0, ls="--", label=r"$\sum C_{t,i}$")
    ax_in.fill_between(t_s, cap, dem, where=(dem > cap), color=C["brick"], alpha=0.18)
    ax_in.set_ylim(0, 118)
    ax_in.set_xlabel("Time $t$ (s)", fontsize=8.0)
    ax_in.set_ylabel("Load (Mbps)", fontsize=8.0)
    ax_in.tick_params(labelsize=7.5)
    ax_in.spines["top"].set_visible(False)
    ax_in.spines["right"].set_visible(False)
    ax_in.grid(True, linestyle=":", color=C["grid"])
    ax_in.legend(loc="upper left", fontsize=7.3, frameon=True, facecolor="white", edgecolor="#CBD5E1")
    ax.text(1.05, 0.18, r"$h_t=[d_{t-W..t-1}],\; c_t=[r_t; a_{t-1}]$", ha="center", va="center", fontsize=7.8, color=C["slate"])

    box(ax, 2.36, 2.12, 2.44, 0.68, fc=C["navy_lt"], ec=C["navy"], lw=0.9, r=0.05)
    ax.text(3.58, 2.63, "1. Low-Rank Bilinear SVD-Ridge", ha="center", va="center", fontsize=8.5, fontweight="bold", color=C["navy"])
    ax.text(3.58, 2.34, r"$\hat{d}_t = 0.25\,d_{t-1} + 0.75\,f_{\mathrm{bil}}(\bar{h}_t \odot \bar{c}_t)$", ha="center", va="center", fontsize=8.0, color=C["ink"])

    box(ax, 2.36, 1.24, 2.44, 0.68, fc=C["amber_lt"], ec=C["amber"], lw=0.9, r=0.05)
    ax.text(3.58, 1.75, "2. Online ACI Conformal Bound", ha="center", va="center", fontsize=8.5, fontweight="bold", color=C["amber"])
    ax.text(3.58, 1.46, r"$\alpha_{t+1} = \alpha_t + \gamma(\alpha - \mathbf{1}\{D_{t+1}>\bar{D}_t^{\mathrm{ACI}}\})$", ha="center", va="center", fontsize=7.8, color=C["ink"])

    box(ax, 2.36, 0.36, 2.44, 0.68, fc=C["teal_lt"], ec=C["teal"], lw=0.95, r=0.05)
    ax.text(3.58, 0.87, "3. Theorem 5 Aggregate-Cap Shield", ha="center", va="center", fontsize=8.5, fontweight="bold", color=C["teal"])
    ax.text(3.58, 0.58, r"$u_{t,i} = \min\{0.98,\, C_{t,i}/\bar{D}_t^{\mathrm{ACI}}\} \to a_t \in \Delta_K$", ha="center", va="center", fontsize=7.9, color=C["ink"])

    arrow(ax, (2.08, 2.46), (2.36, 2.46), color=C["ink"], lw=1.05)
    arrow(ax, (3.58, 2.12), (3.58, 1.92), color=C["ink"], lw=1.05)
    arrow(ax, (3.58, 1.24), (3.58, 1.04), color=C["ink"], lw=1.05)
    arrow(ax, (4.80, 0.70), (5.04, 0.70), color=C["teal"], lw=1.05)

    ax_out = fig.add_axes([0.742, 0.22, 0.232, 0.63])
    meths = ["Static\nUnif.", "Local\nCap", "ACI\nShield", "CVaR\nLP"]
    keys  = ["Static-Uniform", "Bilinear-ICUA", "ACI-Conformal", "CVaR-Stochastic"]
    v_any = [float(sm[k]["v_any"]) * 100.0 for k in keys]
    cols  = [C["muted"], C["brick"], C["teal"], C["navy"]]
    x_pos = np.arange(len(meths))
    bars = ax_out.bar(x_pos, v_any, width=0.58, color=cols, edgecolor=C["ink"], lw=0.6)
    ax_out.set_xticks(x_pos)
    ax_out.set_xticklabels(meths, fontsize=7.4)
    ax_out.set_ylabel(r"SLA Viol. $V^{\mathrm{any}}$ (%)", fontsize=8.0)
    ax_out.set_ylim(0, 62)
    ax_out.tick_params(labelsize=7.5)
    ax_out.spines["top"].set_visible(False)
    ax_out.spines["right"].set_visible(False)
    ax_out.grid(axis="y", linestyle=":", color=C["grid"])
    ax_out.set_axisbelow(True)
    for b, v in zip(bars, v_any):
        ax_out.text(b.get_x() + b.get_width()/2, v + 1.5, f"{v:.1f}%", ha="center", va="bottom",
                    fontsize=7.3, fontweight="bold", color=C["ink"])
    ax.text(5.98, 0.18, "ACI: −21.5 pp viol., 94.1% cov., 0.25 ms", ha="center", va="center",
            fontsize=7.4, fontweight="bold", color=C["teal"])

    fig.savefig(OUT / "pilot_02_fig1.pdf", format="pdf")
    fig.savefig(OUT / "pilot_02_fig1.png", format="png", dpi=220)
    plt.close(fig)


def build_p02_fig2():
    p_tr = Path(r"D:\AI_WORK\Fix_paper\UPGRADE_FIRM_Q1_202612\02_ORAN_Traffic_Steering\results\real_5g_r2d1_trace.csv")
    tr = list(csv.DictReader(p_tr.open(encoding="utf-8")))
    t_s = np.array([float(r["time_s"]) for r in tr])
    dem = np.array([float(r["demand_mbps"]) for r in tr])
    cap = np.array([float(r["cap_total_mbps"]) for r in tr])
    dhat = np.array([float(r["dhat_mbps"]) for r in tr])
    aci_u = np.array([float(r["aci_upper_mbps"]) for r in tr])
    alpha = np.array([float(r["alpha_t"]) for r in tr])
    ex_bil = np.array([float(r["excess_bil_mbps"]) for r in tr])
    ex_aci = np.array([float(r["excess_aci_mbps"]) for r in tr])

    W, H = 7.16, 4.55
    fig, axes = plt.subplots(3, 1, figsize=(W, H), sharex=True,
                             gridspec_kw={"height_ratios": [1.35, 0.88, 1.05], "hspace": 0.26})
    fig.patch.set_facecolor("white")

    burst_mask = dem > cap
    for ax in axes:
        ax.spines["top"].set_visible(False)
        ax.spines["right"].set_visible(False)
        ax.grid(True, linestyle=":", color=C["grid"], alpha=0.8)
        in_seg = False
        s0 = 0
        for idx in range(len(t_s)):
            if burst_mask[idx] and not in_seg:
                in_seg = True
                s0 = t_s[idx] - 1.0
            elif not burst_mask[idx] and in_seg:
                in_seg = False
                ax.axvspan(s0, t_s[idx-1] + 1.0, color=C["brick"], alpha=0.09, zorder=0)
        if in_seg:
            ax.axvspan(s0, t_s[-1] + 1.0, color=C["brick"], alpha=0.09, zorder=0)

    # Panel (a): legend at upper left (open white sky above t=0..150!)
    axes[0].plot(t_s, dem, color=C["ink"], lw=1.2, label=r"Realized 5G demand $D_{t+1}$")
    axes[0].plot(t_s, dhat, color=C["navy"], lw=1.0, ls="--", label=r"Bilinear forecast $\hat{d}_t$")
    axes[0].plot(t_s, aci_u, color=C["teal"], lw=1.35, label=r"ACI upper envelope $\bar{D}_t^{\mathrm{ACI}}$")
    axes[0].plot(t_s, cap, color=C["brick"], lw=1.0, ls=":", label=r"Cluster capacity $\sum_i C_{t,i}$")
    axes[0].set_ylim(0, 145)
    axes[0].set_ylabel("Traffic (Mbps)")
    axes[0].set_title("(a) Real Commercial Irish 5G Demand Tracking & Adaptive Conformal Envelope Over Time", loc="left", fontsize=8.9, pad=4)
    axes[0].legend(loc="upper left", ncol=2, fontsize=7.5, frameon=True, facecolor="white", edgecolor="#CBD5E1")

    # Panel (b): legend placed cleanly in top-right where alpha_t dropped low during surges (t=170..250)
    axes[1].step(t_s, alpha, where="post", color=C["amber"], lw=1.35, label=r"Online quantile level $\alpha_t$")
    axes[1].axhline(0.05, color=C["slate"], lw=0.85, ls="--", label=r"Nominal target $\alpha = 0.05$")
    axes[1].set_ylim(0.0, 0.105)
    axes[1].set_ylabel(r"Level $\alpha_t$")
    axes[1].set_title("(b) Internal Online Calibration Dynamics: Adaptive Miscoverage Response to Surges", loc="left", fontsize=8.9, pad=4)
    axes[1].legend(loc="upper right", ncol=2, fontsize=7.5, frameon=True, facecolor="white", edgecolor="#CBD5E1")

    # Panel (c): Cumulative SLA Violations vs. Irreducible Physical-Surge Floor (crystal-clear step-by-step separation!)
    cum_bil   = np.cumsum(ex_bil > 1e-9)
    cum_aci   = np.cumsum(ex_aci > 1e-9)
    cum_surge = np.cumsum(burst_mask)
    axes[2].step(t_s, cum_bil,   where="post", color=C["brick"], lw=1.45, label=f"Baseline Local Cap ({int(cum_bil[-1])} total; {int(cum_bil[-1]-cum_surge[-1])} preventable)")
    axes[2].step(t_s, cum_aci,   where="post", color=C["teal"],  lw=1.55, label=f"Proposed ACI Shield ({int(cum_aci[-1])} total; {int(cum_aci[-1]-cum_surge[-1])} preventable)")
    axes[2].step(t_s, cum_surge, where="post", color=C["slate"], lw=1.0, ls=":", label=f"Physical Surge Floor ({int(cum_surge[-1])} irreducible)")
    axes[2].fill_between(t_s, cum_aci, cum_bil, step="post", color=C["teal"], alpha=0.16,
                         label=f"Prevented by shield ({int(cum_bil[-1]-cum_aci[-1])} steps, -81%)")
    axes[2].set_ylim(-2, 66)
    axes[2].set_ylabel("Cumul. Viol.")
    axes[2].set_xlabel(r"Near-RT RIC Control Timeline $t$ (seconds; 2 s steps, shaded bands = cluster surges $D_{t+1} > \sum C_{t,i}$)")
    axes[2].set_title("(c) Cumulative SLA Violations Over Time vs. Physical Capacity Floor (Normal vs. Surge Regimes)", loc="left", fontsize=8.9, pad=4)
    axes[2].legend(loc="upper left", ncol=2, fontsize=7.2, frameon=True, facecolor="white", edgecolor="#CBD5E1")

    fig.subplots_adjust(left=0.095, right=0.985, top=0.94, bottom=0.105)
    fig.savefig(OUT / "pilot_02_fig2.pdf", format="pdf")
    fig.savefig(OUT / "pilot_02_fig2.png", format="png", dpi=220)
    plt.close(fig)

if __name__ == "__main__":
    build_p24_fig1()
    build_p24_fig2()
    build_p02_fig1()
    build_p02_fig2()
    print("Refined all 4 clean 0-icon pilot figures cleanly!")
