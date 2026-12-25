"""Command line: collect advisories, compute signatures, measure released files, freeze, compare, report.

The network-heavy steps (``signatures``, ``measure``) write to a work folder; ``freeze`` copies their output to
``results/raw`` (deterministic gzip), and everything after that (``compare``, ``report``) reads only the frozen
files, so the published numbers can be rebuilt without the network. ``spot-check`` re-derives a random sample
of signatures and counts from GitHub and PyPI and compares them with the frozen ones.
"""

from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import io
import json
import sys
import time
from collections import Counter
from pathlib import Path

from . import compare as K
from . import pipeline as P

RAW_FILES = ("units", "signatures", "measurements", "notes")


def _units_by_id(units: list[dict]) -> dict[str, dict]:
    return {u["unit"]: u for u in units}


def write_gz_jsonl(path: Path, rows: list[dict]) -> None:
    """Gzip with a fixed header (no time stamp, no file name), so the same rows give the same bytes."""
    path.parent.mkdir(parents=True, exist_ok=True)
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0, filename="", compresslevel=9) as gz:
        for r in rows:
            gz.write((json.dumps(r, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8"))
    path.write_bytes(buf.getvalue())


def read_gz_jsonl(path: Path) -> list[dict]:
    with gzip.open(path, "rt", encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def load_raw(raw: Path) -> dict[str, list[dict]]:
    return {name: read_gz_jsonl(raw / f"{name}.jsonl.gz") for name in RAW_FILES}


def _collect(a) -> int:
    t = time.time()
    units, stats = P.collect(Path(a.pypa), Path(a.ghsa))
    P.write_jsonl(Path(a.work) / "units.jsonl", units)
    Path(a.work, "collect.json").write_text(json.dumps(stats, indent=1, sort_keys=True) + "\n")
    print(f"{stats['units']} units from {stats['records']} records in {time.time() - t:.0f}s")
    return 0


def _signatures(a) -> int:
    units = P.read_jsonl(Path(a.work) / "units.jsonl")
    sigs = P.signatures(units, Path(a.git_cache), workers=a.workers)
    P.write_jsonl(Path(a.work) / "signatures.jsonl", [sigs[k] for k in sorted(sigs)])
    print(f"{len(sigs)} commits")
    return 0


def _measure(a) -> int:
    units = P.read_jsonl(Path(a.work) / "units.jsonl")
    sigs = {f"{s['repo']}@{s['sha']}": s for s in P.read_jsonl(Path(a.work) / "signatures.jsonl")}
    only = set(a.package) if a.package else None
    rows, notes, net = P.measure(units, sigs, Path(a.cache), workers=a.workers, only=only)
    P.write_jsonl(Path(a.work) / "versions.jsonl", rows)
    P.write_jsonl(Path(a.work) / "notes.jsonl", notes)
    Path(a.work, "network.json").write_text(json.dumps(net, indent=1) + "\n")
    print(f"{len(rows)} measured versions, {net['requests']} requests, {net['bytes'] / 1e6:.0f} MB")
    return 0


def load_excluded(path: Path) -> set[str]:
    """SHA-256 digests of unit IDs that are left out of the published data (one per line, # for comments)."""
    if not path.exists():
        return set()
    return {ln.strip().lower() for ln in path.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.lstrip().startswith("#")}


def is_excluded(unit: str, excluded: set[str]) -> bool:
    return hashlib.sha256(unit.encode("utf-8")).hexdigest() in excluded


def _freeze(a) -> int:
    work, raw = Path(a.work), Path(a.raw)
    excluded = load_excluded(Path(a.exclude))
    units = [u for u in P.read_jsonl(work / "units.jsonl") if not is_excluded(u["unit"], excluded)]
    keep = {u["unit"] for u in units}
    used = {f"{c['repo']}@{c['sha']}" for u in units for c in u["commits"]}
    sigs = [{k: s.get(k, d) for k, d in (("repo", ""), ("sha", ""), ("status", ""), ("authored", ""),
                                         ("committed", ""), ("changed", 0), ("shipped", 0), ("files", []))}
            for s in P.read_jsonl(work / "signatures.jsonl") if f"{s['repo']}@{s['sha']}" in used]
    data = {"units": units,
            "signatures": sorted(sigs, key=lambda s: (s["repo"], s["sha"])),
            "measurements": sorted((r for r in P.read_jsonl(work / "versions.jsonl") if r["unit"] in keep),
                                   key=lambda r: (r["unit"], r["order"])),
            "notes": sorted((n for n in P.read_jsonl(work / "notes.jsonl") if n["unit"] in keep),
                            key=lambda n: n["unit"])}
    for name, rows in data.items():
        write_gz_jsonl(raw / f"{name}.jsonl.gz", rows)
    for extra in ("collect.json", "network.json"):
        if (work / extra).exists():
            (raw / extra).write_text((work / extra).read_text())
    print({k: len(v) for k, v in data.items()}, f"{len(excluded)} unit IDs excluded by list")
    return 0


def _verify_units(a) -> int:
    """A fresh ``collect`` must give exactly the frozen units (after the same exclusions)."""
    excluded = load_excluded(Path(a.exclude))
    fresh = sorted((u for u in P.read_jsonl(Path(a.work) / "units.jsonl") if not is_excluded(u["unit"], excluded)),
                   key=lambda u: u["unit"])
    frozen = sorted(read_gz_jsonl(Path(a.raw) / "units.jsonl.gz"), key=lambda u: u["unit"])
    a_ids, b_ids = {u["unit"] for u in fresh}, {u["unit"] for u in frozen}
    changed = [u["unit"] for u, v in zip(fresh, frozen, strict=False) if u != v] if a_ids == b_ids else []
    if a_ids == b_ids and not changed:
        print(f"units match: {len(frozen)}")
        return 0
    print(f"units differ: {len(a_ids - b_ids)} new, {len(b_ids - a_ids)} missing, {len(changed)} changed")
    for x in sorted(a_ids ^ b_ids)[:10] + changed[:10]:
        print("  ", x)
    return 1


def sig_stats(sigs: list[dict]) -> dict:
    return dict(Counter(s["status"].split(":")[0] for s in sigs))


def _compare(a) -> int:
    raw, out = Path(a.raw), Path(a.out)
    d = load_raw(raw)
    units, sigs, notes = d["units"], d["signatures"], d["notes"]
    byid = _units_by_id(units)
    rows = K.classify(byid, d["measurements"], K.fix_dates(sigs))
    verdicts = K.unit_verdicts(rows)
    summ = K.summary(units, notes, rows, verdicts, sig_stats(sigs))
    summ["sources"] = json.loads(Path(a.sources).read_text()) if Path(a.sources).exists() else {}
    for extra in ("collect.json", "network.json"):
        if (raw / extra).exists():
            summ[extra.split(".")[0]] = json.loads((raw / extra).read_text())
    summ["offsets"] = K.offsets(byid, rows, verdicts)
    review = Path(a.out) / "manual_review.csv"
    if review.exists():
        summ["manual_review"] = K.review_summary(review)
    (out / "summary.json").write_text(json.dumps(summ, indent=1, sort_keys=True) + "\n")
    corr = K.corrections(byid, rows, verdicts)
    (out / "corrections.json").write_text(json.dumps(corr, indent=1, sort_keys=True, ensure_ascii=False) + "\n")
    write_versions_csv(out / "versions.csv", rows)
    write_units_csv(out / "units.csv", units, notes, verdicts)
    print(json.dumps(summ["unit_level"], indent=1, sort_keys=True))
    return 0


def write_versions_csv(path: Path, rows: list[dict]) -> None:
    cols = ["unit", "package", "version", "filename", "sha256", "upload_time", "yanked", "label", "label_final",
            "later_change", "add", "add_hit", "rem", "rem_hit", "ctx", "ctx_hit",
            *[f"claim_{s}" for s in K.SOURCES], *[f"cmp_{s}" for s in K.SOURCES], *[f"conf_{s}" for s in K.SOURCES]]
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(cols)
        for r in sorted(rows, key=lambda r: (r["unit"], r["order"])):
            tot = {k: sum(c[k] for c in r["counts"]) for k in ("add", "add_hit", "rem", "rem_hit", "ctx", "ctx_hit")}
            w.writerow([r["unit"], r["package"], r["version"], r["filename"], r["sha256"], r["upload_time"],
                        int(r["yanked"]), r["label"], r["label_final"], int(r["later_change"]),
                        *[tot[k] for k in ("add", "add_hit", "rem", "rem_hit", "ctx", "ctx_hit")],
                        *["" if r[f"claim_{s}"] is None else int(r[f"claim_{s}"]) for s in K.SOURCES],
                        *[r[f"cmp_{s}"] or "" for s in K.SOURCES],
                        *["" if r[f"conf_{s}"] is None else int(r[f"conf_{s}"]) for s in K.SOURCES]])


def write_units_csv(path: Path, units: list[dict], notes: list[dict], verdicts: dict) -> None:
    status = {n["unit"]: n for n in notes}
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["unit", "package", "pypa_ids", "ghsa_ids", "cve", "commits", "status", "versions_measured",
                    *[f"verdict_{s}" for s in K.SOURCES], *[f"kinds_{s}" for s in K.SOURCES]])
        for u in sorted(units, key=lambda u: u["unit"]):
            n = status.get(u["unit"], {"status": "no fixing commit" if not u["commits"] else "not measured"})
            v = verdicts.get(u["unit"], {})
            w.writerow([u["unit"], u["package"], " ".join(u["ids"]["pypa"]), " ".join(u["ids"]["ghsa"]),
                        " ".join(x for x in u["aliases"] if x.startswith("CVE-")), len(u["commits"]), n["status"],
                        n.get("versions", 0), *[v[s]["primary"] if s in v else "" for s in K.SOURCES],
                        *[" ".join(v[s]["kinds"] + [k + "?" for k in v[s]["unconfirmed"]]) if s in v else ""
                          for s in K.SOURCES]])


def _spot_check(a) -> int:
    from .spotcheck import run
    ok = run(Path(a.raw), Path(a.cache), commits=a.commits, versions=a.versions, seed=a.seed)
    return 0 if ok else 1


def _report(a) -> int:
    from .report import build
    build(Path(a.results), Path(a.figures), Path(a.readme) if a.readme else None, draw_figures=not a.no_figures)
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="patchpresence", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("collect", help="join the PyPA and GitHub advisory databases into units")
    c.add_argument("--pypa", default=".cache/data/pypa-advisory-database")
    c.add_argument("--ghsa", default=".cache/data/advisory-database")
    c.add_argument("--work", default=".cache/work")
    c.set_defaults(func=_collect)
    s = sub.add_parser("signatures", help="fetch every fixing commit and compute its patch signature")
    s.add_argument("--work", default=".cache/work")
    s.add_argument("--git-cache", default=".cache/git")
    s.add_argument("--workers", type=int, default=6)
    s.set_defaults(func=_signatures)
    m = sub.add_parser("measure", help="label released versions around every claimed boundary")
    m.add_argument("--work", default=".cache/work")
    m.add_argument("--cache", default=".cache/pypi")
    m.add_argument("--workers", type=int, default=12)
    m.add_argument("--package", action="append", help="only these packages (repeatable)")
    m.set_defaults(func=_measure)
    f = sub.add_parser("freeze", help="copy the work folder's output to results/raw")
    f.add_argument("--work", default=".cache/work")
    f.add_argument("--raw", default="results/raw")
    f.add_argument("--exclude", default="data/excluded-units.sha256")
    f.set_defaults(func=_freeze)
    vu = sub.add_parser("verify-units", help="check that a fresh collect gives the frozen units")
    vu.add_argument("--work", default=".cache/work")
    vu.add_argument("--raw", default="results/raw")
    vu.add_argument("--exclude", default="data/excluded-units.sha256")
    vu.set_defaults(func=_verify_units)
    k = sub.add_parser("compare", help="claims against released files, from results/raw; writes results/")
    k.add_argument("--raw", default="results/raw")
    k.add_argument("--out", default="results")
    k.add_argument("--sources", default="data/sources.json")
    k.set_defaults(func=_compare)
    sc = sub.add_parser("spot-check", help="re-derive a random sample of signatures and counts from the network")
    sc.add_argument("--raw", default="results/raw")
    sc.add_argument("--cache", default=".cache/spot-check")
    sc.add_argument("--commits", type=int, default=15)
    sc.add_argument("--versions", type=int, default=40)
    sc.add_argument("--seed", type=int, default=2026)
    sc.set_defaults(func=_spot_check)
    r = sub.add_parser("report", help="figures, docs/RESULTS.md and the README block from results/")
    r.add_argument("--results", default="results")
    r.add_argument("--figures", default="docs/figures")
    r.add_argument("--readme", default="README.md")
    r.add_argument("--no-figures", action="store_true", help="write the text only (CI compares text, not PNGs)")
    r.set_defaults(func=_report)
    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
