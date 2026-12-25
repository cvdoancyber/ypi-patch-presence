"""Re-derive a random sample of the frozen results from the network.

``results/raw`` is what ``compare`` and ``report`` read, so anyone can rebuild the published numbers without
the network, but that proves only that the analysis is deterministic, not that the frozen measurements are
right. This module checks the measurements themselves on a seeded sample:

* commits: fetch the fixing commit again and recompute its signature; the hashes must equal the frozen ones;
* versions: ask PyPI for the release file again; its name, size and SHA-256 must equal the frozen row, and the
  counts recomputed from the file's members with the frozen signatures must equal the frozen counts.

A sample that cannot be fetched (a deleted repository, a network error) is reported as unavailable, not as a
mismatch. Nothing here writes to ``results/``.
"""

from __future__ import annotations

import gzip
import json
import random
from pathlib import Path

from . import commits as C
from .presence import counts as count_hits
from .pypi import Dist, Fetcher, choose, project, read_members
from .signature import file_hashes

COUNT_KEYS = ("found", "add", "add_hit", "rem", "rem_hit", "ctx", "ctx_hit")


def _read(raw: Path, name: str) -> list[dict]:
    with gzip.open(raw / f"{name}.jsonl.gz", "rt", encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def _shape(files: list[dict]) -> list[tuple]:
    return sorted((f["path"], tuple(sorted(f["add"])), tuple(sorted(f["rem"])), tuple(sorted(f["ctx"])))
                  for f in files)


def check_commits(sigs: list[dict], cache: Path, n: int, rng: random.Random) -> list[dict]:
    pool = sorted((s for s in sigs if s["status"] == "ok" and s["files"]), key=lambda s: (s["repo"], s["sha"]))
    out = []
    for s in rng.sample(pool, min(n, len(pool))):
        rec = {"repo": s["repo"], "sha": s["sha"]}
        try:
            got = C.fetch(cache, s["repo"], [s["sha"]])
            if got.get(s["sha"]) != "ok":
                rec["result"] = "unavailable"
            else:
                new = C.signature(cache, s["repo"], s["sha"])
                rec["result"] = "match" if new.get("status") == "ok" and _shape(new["files"]) == _shape(s["files"]) \
                    else "mismatch"
        except Exception as e:  # network or git failure: not evidence against the frozen data
            rec["result"] = f"unavailable ({type(e).__name__})"
        out.append(rec)
    return out


def _dist(meta: dict, version: str, filename: str) -> Dist | None:
    files = meta.get("releases", {}).get(version) or []
    d = choose(version, files)
    if d is not None and d.filename == filename:
        return d
    for f in files:  # the chooser may prefer another file today (a new wheel); find the frozen one by name
        if f.get("filename") == filename:
            one = choose(version, [f])
            if one is not None:
                return one
    return None


def check_versions(units: list[dict], sigs: list[dict], rows: list[dict], cache: Path, n: int,
                   rng: random.Random) -> list[dict]:
    byunit = {u["unit"]: u for u in units}
    bysig = {f"{s['repo']}@{s['sha']}": s for s in sigs}
    pool = sorted((r for r in rows if r["label"] in ("patched", "vulnerable", "partial")),
                  key=lambda r: (r["unit"], r["order"]))
    fetcher = Fetcher()
    out = []
    for r in rng.sample(pool, min(n, len(pool))):
        rec = {"unit": r["unit"], "version": r["version"], "filename": r["filename"]}
        try:
            meta = project(fetcher, cache, r["package"])
            d = _dist(meta or {}, r["version"], r["filename"])
            if d is None:
                rec["result"] = "unavailable (file no longer listed)"
                out.append(rec)
                continue
            if d.sha256 != r["sha256"]:
                rec["result"] = "mismatch (sha256)"
                out.append(rec)
                continue
            u = byunit[r["unit"]]
            usable = [bysig[k] for k in (f"{c['repo']}@{c['sha']}" for c in u["commits"])
                      if k in bysig and bysig[k]["status"] == "ok" and bysig[k]["files"]]
            paths = sorted({f["path"] for s in usable for f in s["files"]})
            _, found = read_members(fetcher, d, paths)
            mh = {p: (file_hashes(v[1].decode("utf-8", "replace")) if v else None)
                  for p, v in ((p, found.get(p)) for p in paths)}
            new = [count_hits(s["files"], mh) for s in usable]
            same = len(new) == len(r["counts"]) and all(
                all(a.get(k, 0) == b.get(k, 0) for k in COUNT_KEYS) for a, b in zip(new, r["counts"], strict=True))
            rec["result"] = "match" if same else "mismatch (counts)"
        except Exception as e:
            rec["result"] = f"unavailable ({type(e).__name__})"
        out.append(rec)
    return out


def run(raw: Path, cache: Path, commits: int = 15, versions: int = 40, seed: int = 2026) -> bool:
    rng = random.Random(seed)
    units, sigs, rows = _read(raw, "units"), _read(raw, "signatures"), _read(raw, "measurements")
    cache.mkdir(parents=True, exist_ok=True)
    rc = check_commits(sigs, cache / "git", commits, rng)
    rv = check_versions(units, sigs, rows, cache / "pypi", versions, rng)
    report = {"seed": seed, "commits": rc, "versions": rv}
    (cache / "spot-check.json").write_text(json.dumps(report, indent=1) + "\n")
    bad = 0
    for kind, rs in (("commits", rc), ("versions", rv)):
        tally: dict[str, int] = {}
        for x in rs:
            key = x["result"].split(" ")[0]
            tally[key] = tally.get(key, 0) + 1
        print(f"{kind}: {json.dumps(tally, sort_keys=True)}")
        for x in rs:
            if x["result"].startswith("mismatch"):
                bad += 1
                print("  MISMATCH", json.dumps(x))
    return bad == 0
