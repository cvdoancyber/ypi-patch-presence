"""Figures of the report, drawn from results/summary.json with plain matplotlib.

Each function returns a matplotlib figure; ``save`` writes it as PNG. The look is set here (not by any outside
style), so CI draws the same figures; small rendering differences between matplotlib versions are possible,
which is why CI compares the results files and not the PNGs.
"""

from __future__ import annotations

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.ticker import MaxNLocator  # noqa: E402

WIDTH = 7.2          # inches: a full page width
SIZES = (9, 8, 7)    # base, legend and annotations, ticks
STYLE = {"font.size": SIZES[0], "axes.titlesize": SIZES[0], "axes.labelsize": SIZES[0],
         "legend.fontsize": SIZES[1], "xtick.labelsize": SIZES[2], "ytick.labelsize": SIZES[2],
         "axes.spines.top": False, "axes.spines.right": False, "axes.titlelocation": "left",
         "axes.titleweight": "normal", "legend.frameon": False, "xtick.direction": "out",
         "ytick.direction": "out", "savefig.dpi": 300, "savefig.bbox": "tight", "font.family": "DejaVu Sans"}
INK, GREY, BLUE, ORANGE = "#1a1a1a", "#8c8c8c", "#2b6cb0", "#c05621"

KIND_VI = {
    "missed_fixed": "Bỏ sót: mốc ‘đã vá’ quá sớm",
    "missed_line": "Bỏ sót: nhánh không được liệt kê",
    "missed_start": "Bỏ sót: mốc ‘bắt đầu’ quá muộn",
    "missed_prerelease": "Bỏ sót: bản tiền phát hành",
    "alarm_fixed_earlier": "Báo thừa: bản vá có sớm hơn",
    "alarm_start": "Báo thừa: mốc ‘bắt đầu’ quá sớm",
    "alarm_wide": "Báo thừa: phạm vi quá rộng",
    "alarm_prerelease": "Báo thừa: bản tiền phát hành",
    "unconfirmed": "Lệch nhưng chưa xác nhận",
}
SOURCE_VI = {"pypa_range": "PyPA (phạm vi)", "pypa_versions": "PyPA (danh sách phiên bản)",
             "ghsa_range": "GitHub Advisory Database"}
STATUS_VI = {
    "measured": "Đã đo trên tệp phát hành",
    "no usable fixing commit": "Không có commit vá dùng được",
    "no claimed boundary among released versions": "Không có mốc nào trong các bản đã phát hành",
    "not on PyPI": "Gói không có trên PyPI",
    "no usable release file": "Không có tệp phát hành dùng được",
}
SIG_VI = {
    "ok": "Có chữ ký",
    "no shipped file changed": "Không đổi tệp nào được phát hành",
    "fetch failed": "Không tải được commit",
    "no parent": "Commit không có cha",
    "too many files": "Quá nhiều tệp",
    "no informative line": "Không có dòng đủ thông tin",
}


def _n(x: int) -> str:
    return f"{x:,}".replace(",", ".")


def _style() -> None:
    plt.rcParams.update(STYLE)


def _barh(ax, labels: list[str], values: list[int], color: str) -> None:
    y = list(range(len(labels)))[::-1]
    ax.barh(y, values, color=color, height=0.62)
    ax.set_yticks(y, labels)
    ax.xaxis.set_major_locator(MaxNLocator(5, integer=True))
    ax.grid(axis="x", color="#dddddd", linewidth=0.6)
    ax.set_axisbelow(True)
    ax.tick_params(axis="y", length=0)


def _dots_log(ax, labels: list[str], values: list[int], color: str) -> None:
    """Counts that span three orders of magnitude: dots on a log axis (bars on a log axis would mislead)."""
    y = list(range(len(labels)))[::-1]
    ax.plot(values, y, "o", color=color, markersize=5)
    ax.set_xscale("log")
    ax.set_xlim(1, 2e4)
    ticks = [1, 10, 100, 1000, 10000]
    ax.set_xticks(ticks, [f"{t:,}".replace(",", ".") for t in ticks])
    ax.minorticks_off()
    ax.set_yticks(y, labels)
    ax.set_ylim(-0.6, len(labels) - 0.4)
    ax.grid(axis="x", color="#dddddd", linewidth=0.6)
    ax.set_axisbelow(True)
    ax.tick_params(axis="y", length=0)


def coverage(S: dict):
    """(a) every unit by how far it got; (b) every referenced commit by signature status."""
    _style()
    fig, (a, b) = plt.subplots(2, 1, figsize=(WIDTH, 3.9), sharex=True, layout="constrained",
                               gridspec_kw={"height_ratios": [5, 6]})
    st = sorted(S["unit_status"].items(), key=lambda kv: -kv[1])
    _dots_log(a, [STATUS_VI.get(k, k) for k, _ in st], [v for _, v in st], BLUE)
    a.set_title(f"a  {_n(S['units'])} đơn vị, theo bước cuối cùng đạt được")
    sg = sorted(S["signatures"].items(), key=lambda kv: -kv[1])
    _dots_log(b, [SIG_VI.get(k, k) for k, _ in sg], [v for _, v in sg], INK)
    b.set_title(f"b  {_n(sum(S['signatures'].values()))} commit vá, theo trạng thái chữ ký")
    b.set_xlabel("Số lượng (thang log)")
    return fig


ORDER = ("missed_fixed", "missed_line", "missed_start", "missed_prerelease",
         "alarm_fixed_earlier", "alarm_start", "alarm_wide", "alarm_prerelease", "unconfirmed")


def verdicts(S: dict):
    """Unit-level verdict of each claim source, as small multiples sharing the category axis."""
    _style()
    fig, axes = plt.subplots(1, 2, figsize=(WIDTH, 3.0), sharey=True, sharex=True, layout="constrained")
    for ax, src in zip(axes, ("pypa_range", "ghsa_range"), strict=True):
        v = S["unit_level"][src]
        vals = [v.get(k, 0) for k in ORDER]
        _barh(ax, [KIND_VI[k] for k in ORDER], vals, BLUE if src == "pypa_range" else ORANGE)
        top = max(max(S["unit_level"][x].get(k, 0) for k in ORDER) for x in ("pypa_range", "ghsa_range"))
        for yi, val in zip(range(len(ORDER) - 1, -1, -1), vals, strict=True):
            if val < 0.04 * top:  # a bar too short to see gets its count
                ax.text(val + 0.01 * top, yi, str(val), va="center", fontsize=SIZES[2], color=INK)
        dec = sum(n for k, n in v.items() if k != "inconclusive")
        ax.set_title(f"{SOURCE_VI[src]}: {_n(v.get('consistent', 0))} / {_n(dec)} khớp")
        ax.set_xlabel("Số đơn vị")
    axes[1].tick_params(axis="y", labelleft=False)
    return fig


def offsets(S: dict):
    """How many releases a wrong boundary is off, for the two boundary errors, both databases."""
    _style()
    fig, axes = plt.subplots(1, 2, figsize=(WIDTH, 2.4), sharey=False, layout="constrained")
    ticks = ["1", "2", "3", "4", "5", "≥6"]
    titles = {"alarm_fixed_earlier": "a  Bản vá có sớm hơn mốc ‘đã vá’",
              "missed_fixed": "b  Mốc ‘đã vá’ sớm hơn bản vá thật"}
    for ax, kind in zip(axes, ("alarm_fixed_earlier", "missed_fixed"), strict=True):
        for j, (src, col, hatch) in enumerate((("pypa_range", BLUE, None), ("ghsa_range", ORANGE, "////"))):
            d = S["offsets"][src][kind]
            vals = [d.get(str(i), 0) for i in range(1, 7)]
            xs = [i + (j - 0.5) * 0.38 for i in range(6)]
            ax.bar(xs, vals, width=0.38, color=col, hatch=hatch, edgecolor="white", linewidth=0.4,
                   label=f"{SOURCE_VI[src]} (n = {sum(vals)})")
        ax.set_xticks(range(6), ticks)
        ax.set_xlabel("Số bản phát hành bị ghi sai")
        ax.set_ylabel("Số đơn vị")
        ax.yaxis.set_major_locator(MaxNLocator(5, integer=True))
        ax.set_title(titles[kind])
        ax.legend(loc="upper right")
    return fig


STRATA = (("agree_vulnerable", "Khớp, nhãn ‘còn lỗ hổng’"), ("agree_patched", "Khớp, nhãn ‘đã vá’"),
          ("missed_fixed", KIND_VI["missed_fixed"]), ("missed_line", KIND_VI["missed_line"]),
          ("missed_start", KIND_VI["missed_start"]), ("alarm_fixed_earlier", KIND_VI["alarm_fixed_earlier"]))


def review(S: dict):
    """Precision in the blind manual review: the label (a) and the reported range error (b), Wilson 95 %."""
    _style()
    mr = S["manual_review"]
    fig, axes = plt.subplots(1, 2, figsize=(WIDTH, 2.6), sharey=True, layout="constrained")
    labels = [name for _, name in STRATA]
    y = list(range(len(STRATA)))[::-1]
    for ax, (key, title) in zip(axes, (("label", "a  Nhãn đúng với tệp phát hành"),
                                       ("finding", "b  Sai lệch là có thật")), strict=True):
        for yi, (st, _) in zip(y, STRATA, strict=True):
            m = mr.get(st, {})
            n = m.get("judged" if key == "label" else "finding_judged", 0)
            k = m.get("label_correct" if key == "label" else "finding_correct", 0)
            if not n:
                ax.text(0.02, yi, "không áp dụng", va="center", fontsize=SIZES[2], color=GREY)
                continue
            lo, hi = m[f"{key}_ci95"]
            ax.plot([lo, hi], [yi, yi], color=INK, linewidth=1.2)
            ax.plot([k / n], [yi], "o", color=INK, markersize=4.5)
            ax.text(1.09, yi, f"{k}/{n}", va="center", fontsize=SIZES[2], color=INK, clip_on=False)
        ax.set_xlim(-0.03, 1.05)
        ax.set_xticks([0, 0.25, 0.5, 0.75, 1], ["0", "0,25", "0,5", "0,75", "1"])
        ax.grid(axis="x", color="#dddddd", linewidth=0.6)
        ax.set_axisbelow(True)
        ax.set_xlabel("Tỉ lệ đúng (khoảng Wilson 95 %)")
        ax.set_title(title)
        ax.tick_params(axis="y", length=0)
    axes[0].set_yticks(y, labels)
    return fig


def save(fig, path) -> None:
    fig.savefig(path, metadata={"Software": None})
