"""Report: figures in docs/figures, docs/RESULTS.md and the results block of README.md, all from results/."""

from __future__ import annotations

import json
from pathlib import Path

BEGIN, END = "<!-- results:begin -->", "<!-- results:end -->"
FIGURES = ("coverage", "verdicts", "offsets", "review")
NAMES = {"coverage": "fig1_coverage.png", "verdicts": "fig2_verdicts.png", "offsets": "fig3_offsets.png",
         "review": "fig4_review.png"}


def load(results: Path) -> tuple[dict, list[dict]]:
    S = json.loads((results / "summary.json").read_text(encoding="utf-8"))
    corr = json.loads((results / "corrections.json").read_text(encoding="utf-8"))
    return S, corr


def draw(S: dict, figures: Path) -> list[Path]:
    import matplotlib.pyplot as plt

    from . import figures as F
    figures.mkdir(parents=True, exist_ok=True)
    out = []
    for name in FIGURES:
        if name == "review" and "manual_review" not in S:
            continue
        fig = getattr(F, name)(S)
        F.save(fig, figures / NAMES[name])
        plt.close(fig)
        out.append(figures / NAMES[name])
    return out


def write_text(S: dict, corr: list[dict], docs: Path, readme: Path | None) -> None:
    from .results_md import readme_block, write
    write(S, corr, docs / "RESULTS.md")
    if readme is not None and readme.exists():
        text = readme.read_text(encoding="utf-8")
        if BEGIN in text and END in text:
            head, rest = text.split(BEGIN, 1)
            _, tail = rest.split(END, 1)
            readme.write_text(f"{head}{BEGIN}\n{readme_block(S)}\n{END}{tail}", encoding="utf-8")


def build(results: Path, figures: Path, readme: Path | None = None, draw_figures: bool = True) -> None:
    S, corr = load(results)
    if draw_figures:
        draw(S, figures)
    write_text(S, corr, figures.parent, readme)
