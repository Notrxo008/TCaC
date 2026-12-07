"""Figures for the revised paper, generated from the repository and results/*.json only.

    python scripts/make_figures.py   ->  docs/figures/tcac_fig1_architecture.png
                                        docs/figures/tcac_fig2_scalability.png
"""
from __future__ import annotations

import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs" / "figures"
OUT.mkdir(parents=True, exist_ok=True)
RES = ROOT / "results"

INK, INK2, EDGE, FILL, ACCENT = "#0b0b0b", "#52514e", "#52514e", "#f0efec", "#2a78d6"
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 8})


def box(ax, x, y, w, h, title, lines, accent=False):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.008,rounding_size=0.02",
                                linewidth=1.0 if accent else 0.6,
                                edgecolor=ACCENT if accent else EDGE, facecolor="#eef4fc" if accent else "white"))
    ax.text(x + w / 2, y + h - 0.035, title, ha="center", va="top", fontsize=6.8, fontweight="bold", color=INK)
    ax.text(x + w / 2, y + h - 0.115, "\n".join(lines), ha="center", va="top", fontsize=5.9, color=INK2,
            linespacing=1.25)


def arrow(ax, x0, y0, x1, y1, label=None):
    ax.annotate("", xy=(x1, y1), xytext=(x0, y0),
                arrowprops=dict(arrowstyle="-|>", lw=0.7, color=INK2, shrinkA=0, shrinkB=0, mutation_scale=7))
    if label:
        ax.text((x0 + x1) / 2 + 0.012, (y0 + y1) / 2, label, fontsize=5.6, color=INK2, va="center")


def fig_architecture() -> None:
    """Drawn at print size (one 3.5-in IEEE column) so that all text is >= 5.6 pt."""
    fig, ax = plt.subplots(figsize=(3.45, 2.15), dpi=400)
    fig.subplots_adjust(0, 0, 1, 1)
    ax.set_xlim(-0.006, 1.006); ax.set_ylim(0.005, 0.965); ax.axis("off")
    W, H = 0.305, 0.25
    xs = [0.01, 0.3475, 0.685]
    top, bot = 0.70, 0.37
    box(ax, xs[0], top, W, H, "1 Requirement", ["YAML catalogue:", "clause, typed source,", "mapping strength"])
    box(ax, xs[1], top, W, H, "2 Technical control", ["observable property", "of the declared", "configuration"])
    box(ax, xs[2], top, W, H, "3 PaC rule", ["deterministic check", "POL-001 ... POL-015", "(pass, reason, evidence)"])
    box(ax, xs[2], bot, W, H, "4 Plan model", ["terraform show -json;", "references and module", "inputs resolved"])
    box(ax, xs[1], bot, W, H, "5 Evaluation", ["rule × resource;", "finding carries the", "full chain 1-3"], accent=True)
    box(ax, xs[0], bot, W, H, "6 Audit evidence", ["JSON report with", "SHA-256 of plan,", "catalogue, rules"], accent=True)
    arrow(ax, xs[0] + W, top + H / 2, xs[1], top + H / 2)
    arrow(ax, xs[1] + W, top + H / 2, xs[2], top + H / 2)
    arrow(ax, xs[2] + W / 2, top, xs[2] + W / 2, bot + H)
    arrow(ax, xs[2], bot + H / 2, xs[1] + W, bot + H / 2)
    arrow(ax, xs[1], bot + H / 2, xs[0] + W, bot + H / 2)
    cons = [("CI/CD gate", "exit 1 on any FAIL"), ("Report", "auditor-readable"), ("Dashboard", "scan history")]
    for i, (t, d) in enumerate(cons):
        x = xs[i]
        ax.add_patch(FancyBboxPatch((x, 0.02), W, 0.15, boxstyle="round,pad=0.008,rounding_size=0.02",
                                    linewidth=0.5, edgecolor=EDGE, facecolor=FILL))
        ax.text(x + W / 2, 0.125, t, ha="center", va="center", fontsize=6.6, fontweight="bold", color=INK)
        ax.text(x + W / 2, 0.06, d, ha="center", va="center", fontsize=5.8, color=INK2)
    ax.plot([xs[0] + W / 2, xs[2] + W / 2], [0.27, 0.27], color=INK2, lw=0.6)
    ax.plot([xs[0] + W / 2, xs[0] + W / 2], [bot, 0.27], color=INK2, lw=0.6)
    for i in range(3):
        arrow(ax, xs[i] + W / 2, 0.27, xs[i] + W / 2, 0.175)
    fig.savefig(OUT / "tcac_fig1_architecture.png", facecolor="white")
    plt.close(fig)


def fig_scalability() -> None:
    v2 = json.loads((RES / "e8_v2.json").read_text())
    fig, ax = plt.subplots(figsize=(3.4, 2.3), dpi=300)
    for d, color, marker, name in ((v2, "#2a78d6", "o", "TCaC"),):
        xs = [r["resources"] for r in d["rows"]]
        ys = [r["median_s"] * 1000 for r in d["rows"]]
        ax.plot(xs, ys, color=color, lw=2, marker=marker, ms=4.5, markeredgecolor="white", markeredgewidth=0.8,
                label=f"{name}, slope {d['loglog_slope_largest4']:.2f}")
    ax.set_xscale("log"); ax.set_yscale("log")
    ax.set_xlabel("Resources in plan (log scale)", color=INK)
    ax.set_ylabel("Median scan time, ms (log scale)", color=INK)
    ax.grid(True, which="major", color="#e4e3df", lw=0.6)
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    for s in ("left", "bottom"):
        ax.spines[s].set_color("#9a9994")
    ax.tick_params(colors=INK2, labelsize=7)
    ax.legend(frameon=False, fontsize=6.5, loc="upper left")
    fig.savefig(OUT / "tcac_fig2_scalability.png", bbox_inches="tight", facecolor="white")
    plt.close(fig)


if __name__ == "__main__":
    fig_architecture()
    if (RES / "e8_v2.json").exists():
        fig_scalability()
    print("figures ->", OUT)
