"""What the advisories claim against what the released files show.

Labels are recomputed here from the stored counts (``presence.label``), so a change of thresholds needs no new
download. Before comparing, a guard keeps them conservative within a release line (same major.minor): once a
line has gone from vulnerable to patched, a later version of that line that looks vulnerable is ``unclear`` (a
"later change"): such a pattern is far more often a rewrite, or a fix reverted in favour of another one, than a
real regression, and the released files alone cannot tell them apart.

Then, for a version with a decided label and a claim from a source:

* ``agree``: claimed affected and vulnerable, or claimed not affected and patched;
* a miss (claimed not affected, but vulnerable), of one of four kinds:
  ``missed_fixed``: the source says this release is fixed (a fixed or last-affected boundary at or below it in
  the same release line, or, for a line without a boundary, a release made after the fix whose line only gets
  the fix later), but the released file has not got the fix;
  ``missed_start``: the source starts the affected range of this line above this version;
  ``missed_line``: the source has no boundary in this release line, and the release predates the fix: an older
  line left out of the ranges, usually one past its end of life;
  ``missed_prerelease``: a pre-release, left out by PEP 440 ordering (``introduced: 3.0`` excludes ``3.0rc1``);
* a false alarm (claimed affected, but the fix is in the released file), of four kinds:
  ``alarm_prerelease``: a pre-release that already has the fix, counted as affected by PEP 440 ordering
  (``fixed: 2.9.0`` covers ``2.9.0rc3``);
  ``alarm_fixed_earlier``: the fix is already in this final release, below the next claimed fixed boundary;
  ``alarm_start``: a later release of the same line, still below that boundary, is vulnerable, so this one
  predates the vulnerable code;
  ``alarm_wide``: the fix is in a release that a range without a fixed boundary above it calls affected.

A miss or a false alarm is ``confirmed`` when something besides the line pairs supports it:

* a miss: the version was uploaded before the fixing commit was authored (it cannot contain the fix), or a
  later version of the same line does contain the fix (so the fix exists in this form and arrived later);
* a false alarm: the version was uploaded after the fixing commit was authored (it can contain the fix), or the
  kind is ``alarm_start`` (an older version that predates the vulnerable code).

Unconfirmed ones (for instance a fix that reached another release line in a different form) are reported apart.
A unit gets every confirmed kind found among its versions; its primary verdict is the first of ``ORDER`` present,
else ``unconfirmed`` if only unconfirmed kinds were found.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import UTC, datetime

from .osv import parse, ranges_affect
from .presence import combine, label

SOURCES = ("pypa_range", "pypa_versions", "ghsa_range")
MISSES = ("missed_fixed", "missed_line", "missed_start", "missed_prerelease")
ALARMS = ("alarm_fixed_earlier", "alarm_start", "alarm_wide", "alarm_prerelease")
ORDER = ("missed_fixed", "alarm_fixed_earlier", "missed_line", "missed_start", "alarm_start", "alarm_wide",
         "missed_prerelease", "alarm_prerelease", "unconfirmed", "consistent", "inconclusive")


def line_of(version: str) -> tuple:
    v = parse(version)
    if v is None:
        return ()
    rel = (*v.release, 0)
    return (v.epoch, rel[0], rel[1])


def is_pre(version: str) -> bool:
    v = parse(version)
    return bool(v and (v.is_prerelease or v.is_devrelease))


def relabel(r: dict, **thresholds) -> str:
    """The version's label from its stored counts (``error`` stays an error)."""
    if r.get("error"):
        return "error"
    labels = [label(c, **thresholds) for c in r["counts"]]
    r["commit_labels_final"] = labels
    return combine(labels, r.get("grouping") or [list(range(len(labels)))])


def guard(rows: list[dict]) -> None:
    """Sets ``later_change`` and downgrades it to ``unclear``, on the rows of one unit (sorted by version).

    Within a release line, a version that looks vulnerable after the line has gone from vulnerable to patched
    is a later change. Patched-looking versions before any vulnerable one (code that a later regression
    removed and the fix restored) do not count as the fix having arrived.
    """
    by_line: dict[tuple, list[dict]] = defaultdict(list)
    for r in rows:
        r["later_change"] = False
        by_line[line_of(r["version"])].append(r)
    for rs in by_line.values():
        state = "start"
        for r in rs:
            if r["label_final"] == "vulnerable":
                if state == "fixed":
                    r["label_final"], r["later_change"] = "unclear", True
                else:
                    state = "vulnerable"
            elif r["label_final"] == "patched" and state == "vulnerable":
                state = "fixed"


def _ts(text: str) -> datetime | None:
    try:
        t = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return None
    return t if t.tzinfo else t.replace(tzinfo=UTC)


def fix_dates(sigs: list[dict]) -> dict[str, datetime]:
    """sha -> author date of the fixing commit."""
    out = {}
    for sg in sigs:
        t = _ts(sg.get("authored", ""))
        if t is not None:
            out[sg["sha"]] = t
    return out


def _evidence(row: dict, rs: list[dict], fix_at: datetime | None) -> tuple[bool, bool, bool]:
    """(uploaded before the fix was authored, uploaded after it, a later version of the same line is patched)."""
    up = _ts(row.get("upload_time", ""))
    line = line_of(row["version"])
    later_fixed = any(x["order"] > row["order"] and line_of(x["version"]) == line and x["label_final"] == "patched"
                      for x in rs)
    known = up is not None and fix_at is not None
    return known and up < fix_at, known and up >= fix_at, later_fixed


def _events(ranges: list[dict]) -> list[tuple[str, str]]:
    out = []
    for rg in ranges or []:
        if rg.get("type") != "ECOSYSTEM":
            continue
        for e in rg.get("events") or []:
            for k, v in e.items():
                if not (k == "introduced" and str(v) == "0"):
                    out.append((k, str(v)))
    return out


def _miss(row: dict, rs: list[dict], events: list[tuple[str, str]], fix_at: datetime | None) -> tuple[str, bool]:
    """Kind and confirmation of a miss (claimed not affected, files vulnerable)."""
    before, after, later_fixed = _evidence(row, rs, fix_at)
    if is_pre(row["version"]):
        return "missed_prerelease", before or later_fixed
    line, v = line_of(row["version"]), parse(row["version"])
    same = [(k, parse(x)) for k, x in events if line_of(x) == line and parse(x) is not None]
    if not same:
        # a line with no boundary of its own: an older line left out (usually end of life) when the release
        # predates the fix; a later release that the range implies is fixed when the fix only arrives later
        if after and later_fixed:
            return "missed_fixed", True
        return "missed_line", before or later_fixed
    if any(k == "introduced" and x > v for k, x in same) and not any(
            k in ("fixed", "last_affected") and x <= v for k, x in same):
        return "missed_start", before or later_fixed
    return "missed_fixed", before or later_fixed


def _alarm(row: dict, rs: list[dict], events: list[tuple[str, str]], fix_at: datetime | None) -> tuple[str, bool]:
    """Kind and confirmation of a false alarm (claimed affected, files patched)."""
    _, after, _ = _evidence(row, rs, fix_at)
    if is_pre(row["version"]):
        return "alarm_prerelease", after
    line, v = line_of(row["version"]), parse(row["version"])
    above = sorted(x for k, x in ((k, parse(x)) for k, x in events) if k == "fixed" and x is not None and x > v)
    nxt = above[0] if above else None
    later = [x for x in rs if x["order"] > row["order"] and line_of(x["version"]) == line
             and (nxt is None or parse(x["version"]) < nxt)]
    if any(x["label_final"] == "vulnerable" for x in later):
        return "alarm_start", True                      # this release predates the vulnerable code
    if nxt is not None:
        return "alarm_fixed_earlier", after
    return "alarm_wide", after


def claims_of(cl: dict, version: str) -> dict:
    """What each source says about one version: True (affected), False, or None (no usable claim)."""
    return {"pypa_range": ranges_affect(cl["pypa_range"], version) if cl["pypa_range"] else None,
            "pypa_versions": (version in set(cl["pypa_versions"])) if cl["pypa_versions"] else None,
            "ghsa_range": ranges_affect(cl["ghsa_range"], version) if cl["ghsa_range"] else None}


def classify(units: dict[str, dict], rows: list[dict], dates: dict[str, datetime] | None = None,
             **thresholds) -> list[dict]:
    """Adds ``label_final``, ``later_change``, ``cmp_<source>`` and ``conf_<source>`` to every row."""
    dates = dates or {}
    by_unit: dict[str, list[dict]] = defaultdict(list)
    for r in rows:
        by_unit[r["unit"]].append(r)
    for unit, rs in by_unit.items():
        rs.sort(key=lambda r: r["order"])
        for r in rs:
            r["label_final"] = relabel(r, **thresholds)
        guard(rs)
        cl = units[unit]["claims"]
        for r in rs:  # claims are re-evaluated here, so a change to the range rules needs no new measurement
            r.update({f"claim_{s}": v for s, v in claims_of(cl, r["version"]).items()})
        events = {"pypa_range": _events(cl["pypa_range"]), "pypa_versions": _events(cl["pypa_range"]),
                  "ghsa_range": _events(cl["ghsa_range"])}
        known = [dates[c] for c in rs[0].get("commits", []) if c in dates] if rs else []
        fix_at = min(known) if known else None
        for r in rs:
            lab = r["label_final"]
            for s in SOURCES:
                claim = r[f"claim_{s}"]
                verdict, conf = None, None
                if claim is not None and lab in ("patched", "vulnerable"):
                    if (claim and lab == "vulnerable") or (not claim and lab == "patched"):
                        verdict = "agree"
                    else:
                        verdict, conf = (_alarm if claim else _miss)(r, rs, events[s], fix_at)
                r[f"cmp_{s}"], r[f"conf_{s}"] = verdict, conf
    return rows


def unit_verdicts(rows: list[dict]) -> dict[str, dict[str, dict]]:
    """unit -> source -> {"primary", "kinds" (confirmed), "unconfirmed"} for the sources that claim something."""
    by_unit: dict[str, list[dict]] = defaultdict(list)
    for r in rows:
        by_unit[r["unit"]].append(r)
    out: dict[str, dict[str, dict]] = {}
    for unit, rs in by_unit.items():
        per: dict[str, dict] = {}
        for s in SOURCES:
            if all(r[f"claim_{s}"] is None for r in rs):
                continue
            vs = [(r[f"cmp_{s}"], r[f"conf_{s}"]) for r in rs if r[f"cmp_{s}"]]
            kinds = sorted({k for k, c in vs if k != "agree" and c}, key=ORDER.index)
            unconf = sorted({k for k, c in vs if k != "agree" and not c} - set(kinds), key=ORDER.index)
            if not vs:
                primary = "inconclusive"
            elif kinds:
                primary = kinds[0]
            elif unconf:
                primary = "unconfirmed"
            else:
                primary = "consistent"
            per[s] = {"primary": primary, "kinds": kinds, "unconfirmed": unconf}
        out[unit] = per
    return out


def transitions(rs: list[dict]) -> list[str]:
    """Versions at which a release line's files switch from vulnerable to patched (unclear versions skipped)."""
    out = []
    by_line: dict[tuple, list[dict]] = defaultdict(list)
    for r in sorted(rs, key=lambda r: r["order"]):
        by_line[line_of(r["version"])].append(r)
    for line in sorted(by_line):
        prev = None
        for r in by_line[line]:
            lab = r["label_final"]
            if lab not in ("patched", "vulnerable"):
                continue
            if prev == "vulnerable" and lab == "patched":
                out.append(r["version"])
            prev = lab
    return out


def corrections(units: dict[str, dict], rows: list[dict], verdicts: dict) -> list[dict]:
    """Evidence and suggested boundaries for every unit that some source gets wrong on a final release."""
    from .osv import boundary_events
    by_unit: dict[str, list[dict]] = defaultdict(list)
    for r in rows:
        by_unit[r["unit"]].append(r)
    serious = set(MISSES[:3]) | set(ALARMS[:3])
    out = []
    for unit, vs in sorted(verdicts.items()):
        bad = {s: v for s, v in vs.items() if set(v["kinds"]) & serious}
        if not bad:
            continue
        u = units[unit]
        rs = sorted(by_unit[unit], key=lambda r: r["order"])
        out.append({
            "unit": unit, "package": u["package"], "ids": u["ids"],
            "aliases": [a for a in u["aliases"] if a.startswith("CVE-")],
            "verdicts": {s: v["kinds"] for s, v in bad.items()},
            "claimed_boundaries": {"pypa_range": boundary_events(u["claims"]["pypa_range"]),
                                   "ghsa_range": boundary_events(u["claims"]["ghsa_range"])},
            "first_patched_per_line": transitions(rs),
            "evidence": [{"version": r["version"], "label": r["label_final"], "file": r["filename"],
                          "sha256": r["sha256"], **{s: r[f"cmp_{s}"] for s in bad}}
                         for r in rs if any(r[f"cmp_{s}"] in serious and r[f"conf_{s}"] for s in bad)],
            "commits": [f"https://github.com/{c['repo']}/commit/{c['sha']}" for c in u["commits"]],
        })
    return out


def summary(units: list[dict], notes: list[dict], rows: list[dict], verdicts: dict, sig_stats: dict) -> dict:
    unit_level = {s: dict(Counter(v[s]["primary"] for v in verdicts.values() if s in v)) for s in SOURCES}
    kinds_any = {s: dict(Counter(k for v in verdicts.values() if s in v for k in v[s]["kinds"])) for s in SOURCES}
    unconf_any = {s: dict(Counter(k for v in verdicts.values() if s in v for k in v[s]["unconfirmed"]))
                  for s in SOURCES}
    version_level = {s: dict(Counter(r[f"cmp_{s}"] + ("" if r[f"conf_{s}"] in (None, True) else " (unconfirmed)")
                                     for r in rows if r[f"cmp_{s}"])) for s in SOURCES}
    both = [v for v in verdicts.values() if "pypa_range" in v and "ghsa_range" in v]
    pair = Counter((v["pypa_range"]["primary"], v["ghsa_range"]["primary"]) for v in both)
    return {
        "units": len(units), "units_with_commit": sum(1 for u in units if u["commits"]),
        "unit_status": dict(Counter(n["status"].split(":")[0] for n in notes)),
        "signatures": sig_stats, "versions_measured": len(rows),
        "labels": dict(Counter(r["label"] for r in rows)),
        "labels_final": dict(Counter(r["label_final"] for r in rows)),
        "later_changes": sum(1 for r in rows if r["later_change"]),
        "version_level": version_level, "unit_level": unit_level, "unit_kinds": kinds_any,
        "unit_kinds_unconfirmed": unconf_any,
        "pypa_vs_ghsa": {f"{a} | {b}": n for (a, b), n in sorted(pair.items())},
        "units_decided": sum(1 for v in verdicts.values() if any(x["primary"] != "inconclusive" for x in v.values())),
    }


def offsets(units: dict[str, dict], rows: list[dict], verdicts: dict) -> dict[str, dict[str, dict]]:
    """How many releases a wrong boundary is off, per source and kind (confirmed, final releases only).

    For ``alarm_fixed_earlier``: releases from the first claimed-affected release that has the fix to the release
    at the next claimed fixed boundary. For ``missed_fixed``: releases from the first release that the claim
    calls fixed (walking back through the line from the last miss) to the first release of the line that has
    the fix. Both count the releases that the claim gets wrong; 6 stands for 6 or more.
    """
    by_unit: dict[str, list[dict]] = defaultdict(list)
    for r in rows:
        by_unit[r["unit"]].append(r)
    out: dict[str, dict[str, dict]] = {}
    for s in SOURCES:
        ev_key = "ghsa_range" if s == "ghsa_range" else "pypa_range"
        per: dict[str, Counter] = {"alarm_fixed_earlier": Counter(), "missed_fixed": Counter()}
        for unit, v in verdicts.items():
            if s not in v:
                continue
            rs = sorted(by_unit[unit], key=lambda r: r["order"])
            for kind in per:
                if kind not in v[s]["kinds"]:
                    continue
                hit = [r for r in rs if r[f"cmp_{s}"] == kind and r[f"conf_{s}"]]
                if not hit:
                    continue
                if kind == "alarm_fixed_earlier":
                    r0 = hit[0]
                    ev = _events(units[unit]["claims"][ev_key])
                    above = sorted(x for k, x in ((k, parse(x)) for k, x in ev)
                                   if k == "fixed" and x is not None and x > parse(r0["version"]))
                    tgt = next((r for r in rs if above and parse(r["version"]) >= above[0]), None)
                    if tgt is not None:
                        per[kind][min(tgt["order"] - r0["order"], 6)] += 1
                else:
                    r0 = hit[-1]
                    line = line_of(r0["version"])
                    fx = next((r for r in rs if r["order"] > r0["order"] and line_of(r["version"]) == line
                               and r["label_final"] == "patched"), None)
                    start = r0
                    for r in reversed([r for r in rs if r["order"] < r0["order"] and line_of(r["version"]) == line]):
                        if r[f"claim_{s}"] is not False:
                            break
                        start = r
                    if fx is not None:
                        per[kind][min(fx["order"] - start["order"], 6)] += 1
        out[s] = {k: {str(n): c[n] for n in sorted(c)} for k, c in per.items()}
    return out


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5) / d
    return (round(c - h, 3), round(c + h, 3))


def review_summary(path) -> dict:
    """Precision of the verdicts in the blind manual review, per stratum (Wilson 95% interval)."""
    import csv
    with open(path, encoding="utf-8") as fh:
        cases = list(csv.DictReader(fh))
    groups = {s: [c for c in cases if c["stratum"] == s] for s in sorted({c["stratum"] for c in cases})}
    groups["all misses"] = [c for c in cases if c["stratum"].startswith("missed_")]
    groups["all alarms"] = [c for c in cases if c["stratum"].startswith("alarm_")]
    groups["all cases"] = cases
    out = {}
    for stratum, cs in groups.items():
        judged = [c for c in cs if c["label_correct"] in ("1", "0")]
        ok = [c for c in judged if c["label_correct"] == "1"]
        finding = [c for c in judged if c["finding_correct"] in ("1", "0")]
        fok = [c for c in finding if c["finding_correct"] == "1"]
        out[stratum] = {"cases": len(cs), "judged": len(judged), "label_correct": len(ok),
                        "label_precision": round(len(ok) / len(judged), 3) if judged else None,
                        "label_ci95": wilson(len(ok), len(judged)),
                        "finding_correct": len(fok), "finding_judged": len(finding),
                        "finding_precision": round(len(fok) / len(finding), 3) if finding else None,
                        "finding_ci95": wilson(len(fok), len(finding)),
                        "causes": dict(Counter(c["cause"] for c in cs if c["cause"]))}
    return out
