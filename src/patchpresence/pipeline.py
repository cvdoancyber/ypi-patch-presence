"""The measurement: from advisories to one label per (vulnerability, package, version).

1. ``collect``: join the two advisory databases into units (one vulnerability in one package).
2. ``signatures``: fetch every fixing commit by hash (depth 2) and compute its patch signature.
3. ``measure``: for every package, read the matching files of the released versions around each claimed
   boundary, count signature lines and label each version; where the labels show that the real boundary lies
   outside the window, widen it (up to three times by six versions).
"""

from __future__ import annotations

import json
import sqlite3
import threading
import zlib
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from . import commits as C
from .advisories import build_units, load_ghsa, load_pypa
from .compare import claims_of
from .presence import combine, counts, groups, label
from .pypi import Fetcher, project, read_members, releases
from .signature import file_hashes

SOURCES = ("pypa_range", "pypa_versions", "ghsa_range")
SPAN = 6          # versions on each side of a boundary
ROUNDS = 3        # widenings


def collect(pypa_root: Path, ghsa_root: Path) -> tuple[list[dict], dict]:
    recs = load_pypa(pypa_root) + load_ghsa(ghsa_root)
    units, skipped = build_units(recs)
    stats = {"records": {"pypa": sum(r.source == "pypa" for r in recs), "ghsa": sum(r.source == "ghsa" for r in recs)},
             "skipped": skipped, "units": len(units)}
    return [u.__dict__ for u in units], stats


def signatures(units: list[dict], git_cache: Path, workers: int = 6, log=print) -> dict[str, dict]:
    """sha -> signature for every full-hash GitHub commit named by any unit."""
    by_repo: dict[str, set[str]] = {}
    for u in units:
        for c in u["commits"]:
            by_repo.setdefault(c["repo"], set()).add(c["sha"])
    out: dict[str, dict] = {}

    def fetch(repo: str) -> dict[str, str]:
        try:
            return C.fetch(git_cache, repo, sorted(by_repo[repo]))
        except Exception as e:                      # timeouts, removed repositories
            return {s: f"fetch failed: {type(e).__name__}" for s in by_repo[repo]}

    def sign(repo: str, sha: str) -> dict:
        try:
            return C.signature(git_cache, repo, sha)
        except Exception as e:
            return {"repo": repo, "sha": sha, "status": f"signature failed: {type(e).__name__}", "files": []}

    repos = sorted(by_repo)
    todo = []
    with ThreadPoolExecutor(workers) as ex:
        futs = {ex.submit(fetch, r): r for r in repos}
        for i, f in enumerate(as_completed(futs), 1):
            repo = futs[f]
            for sha, st in f.result().items():
                if st == "ok":
                    todo.append((repo, sha))
                else:
                    out[f"{repo}@{sha}"] = {"repo": repo, "sha": sha, "status": st, "files": []}
            if i % 200 == 0:
                log(f"  fetched {i}/{len(repos)} repositories")
    with ThreadPoolExecutor(workers) as ex:
        for i, sig in enumerate(ex.map(lambda rs: sign(*rs), sorted(todo)), 1):
            out[f"{sig['repo']}@{sig['sha']}"] = sig
            if i % 500 == 0:
                log(f"  signed {i}/{len(todo)} commits")
    return out


def claims(unit: dict, version: str) -> dict:
    return claims_of(unit["claims"], version)


def initial_window(claimed: list[dict]) -> set[int]:
    idx: set[int] = set()
    n = len(claimed)
    for s in SOURCES:
        seq = [c[s] for c in claimed]
        for i in range(n - 1):
            if seq[i] is not None and seq[i + 1] is not None and seq[i] != seq[i + 1]:
                idx.update(range(max(0, i - SPAN + 1), min(n, i + SPAN + 1)))
    return idx


def widen(window: set[int], labels: dict[int, str], n: int) -> set[int]:
    """More versions where the measured labels say the real boundary lies outside the window."""
    decided = sorted(i for i in window if labels.get(i) in ("patched", "vulnerable"))
    extra: set[int] = set()
    if not decided:
        return extra
    lo, hi = min(window), max(window)
    if labels[decided[-1]] == "vulnerable" and hi < n - 1:
        extra.update(range(hi + 1, min(n, hi + 1 + SPAN)))
    if labels[decided[0]] == "patched" and lo > 0:
        extra.update(range(max(0, lo - SPAN), lo))
    # a run of vulnerable versions inside the window that ends at its edge with unmeasured neighbours
    return extra - window


class MemberCache:
    """Matched members of released files (compressed contents), keyed by file SHA-256 and repository path.

    Contents rather than hashes are kept so that a change to the signature method needs no new download.
    SQLite, shared by all threads behind one lock; this cache is local and never published.
    """

    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.lock = threading.Lock()
        self.hashes: dict[tuple[str, str], set[str]] = {}
        with self.lock:
            self.db.execute("create table if not exists member (sha256 text, repo_path text, member text, content blob,"
                            " primary key (sha256, repo_path))")
            self.db.execute("create table if not exists artifact (sha256 text primary key, n_members int, error text)")
            self.db.commit()

    def get(self, sha: str, paths: list[str]) -> tuple[dict, list[str], str | None]:
        with self.lock:
            art = self.db.execute("select n_members, error from artifact where sha256=?", (sha,)).fetchone()
            rows = self.db.execute("select repo_path, member, content from member where sha256=?", (sha,)).fetchall()
        have = {p: (m, c) for p, m, c in rows}
        missing = [p for p in paths if p not in have]
        return have, missing, ("unseen" if art is None else art[1])

    def put(self, sha: str, n_members: int, error: str | None, found: dict[str, tuple[str, bytes] | None]) -> None:
        with self.lock:
            self.db.execute("insert or replace into artifact values (?,?,?)", (sha, n_members, error))
            for p, v in found.items():
                m, data = v if v else (None, None)
                self.db.execute("insert or replace into member values (?,?,?,?)",
                                (sha, p, m, zlib.compress(data) if data is not None else None))
            self.db.commit()

    def file_hashes(self, sha: str, member: str, content: bytes) -> set[str]:
        key = (sha, member)
        hs = self.hashes.get(key)
        if hs is None:
            hs = file_hashes(zlib.decompress(content).decode("utf-8", "replace"))
            if len(self.hashes) > 20000:
                self.hashes.clear()
            self.hashes[key] = hs
        return hs


def _member_hashes(fetcher: Fetcher, mc: MemberCache, dist,
                   paths: list[str]) -> tuple[dict[str, set[str] | None], dict]:
    have, missing, err = mc.get(dist.sha256, paths)
    info = {"error": err if err not in (None, "unseen") else None}
    if missing and err in (None, "unseen"):
        try:
            members, found = read_members(fetcher, dist, missing)
            got = {p: found.get(p) for p in missing}
            mc.put(dist.sha256, len(members), None, got)
            have.update({p: (v[0], zlib.compress(v[1])) if v else (None, None) for p, v in got.items()})
            info["error"] = None
        except Exception as e:
            mc.put(dist.sha256, 0, f"{type(e).__name__}: {str(e)[:120]}", {})
            info["error"] = f"{type(e).__name__}"
    out: dict[str, set[str] | None] = {}
    for p in paths:
        m, c = have.get(p, (None, None))
        out[p] = mc.file_hashes(dist.sha256, m, c) if m is not None and c is not None else None
    return out, info


def measure_package(pkg: str, units: list[dict], sigs: dict[str, dict], fetcher: Fetcher, cache: Path,
                    mc: MemberCache, vpool: ThreadPoolExecutor | None = None) -> tuple[list[dict], list[dict]]:
    """Rows (one per unit and measured version) and per-unit notes for one package."""
    meta = project(fetcher, cache, pkg)
    notes, rows = [], []
    if meta is None:
        return rows, [{"unit": u["unit"], "status": "not on PyPI"} for u in units]
    dists = releases(meta)
    if not dists:
        return rows, [{"unit": u["unit"], "status": "no usable release file"} for u in units]
    versions = [d.version for d in dists]
    plan = []
    for u in units:
        usable = [sigs[k] for k in (f"{c['repo']}@{c['sha']}" for c in u["commits"])
                  if k in sigs and sigs[k].get("status") == "ok" and sigs[k]["files"]]
        if not usable:
            notes.append({"unit": u["unit"], "status": "no usable fixing commit"})
            continue
        claimed = [claims(u, v) for v in versions]
        win = initial_window(claimed)
        if not win:
            notes.append({"unit": u["unit"], "status": "no claimed boundary among released versions"})
            continue
        plan.append({"unit": u, "sigs": usable, "grouping": groups(usable), "claimed": claimed, "window": win,
                     "labels": {}, "per_commit": {}})
    for _ in range(ROUNDS + 1):
        todo: dict[int, set[str]] = {}
        for p in plan:
            for i in p["window"]:
                if i not in p["labels"]:
                    todo.setdefault(i, set()).update(f["path"] for s in p["sigs"] for f in s["files"])
        if not todo:
            break
        measured: dict[int, tuple[dict, dict]] = {}
        if vpool is None:
            for i, paths in sorted(todo.items()):
                measured[i] = _member_hashes(fetcher, mc, dists[i], sorted(paths))
        else:
            futs = {i: vpool.submit(_member_hashes, fetcher, mc, dists[i], sorted(paths)) for i, paths in todo.items()}
            measured = {i: f.result() for i, f in sorted(futs.items())}
        for p in plan:
            for i in p["window"]:
                if i in p["labels"] or i not in measured:
                    continue
                mh, info = measured[i]
                cs = [counts(s["files"], mh) for s in p["sigs"]]
                ls = [label(c) for c in cs]
                p["per_commit"][i] = (cs, ls, info)
                p["labels"][i] = "error" if info.get("error") else combine(ls, p["grouping"])
            extra = widen(p["window"], p["labels"], len(dists))
            p["window"] |= extra
    for p in plan:
        u = p["unit"]
        for i in sorted(p["labels"]):
            d = dists[i]
            cs, ls, info = p["per_commit"][i]
            rows.append({"unit": u["unit"], "package": pkg, "version": d.version, "order": i, "filename": d.filename,
                         "sha256": d.sha256, "kind": d.kind, "upload_time": d.upload_time, "yanked": d.yanked,
                         **{f"claim_{s}": p["claimed"][i][s] for s in SOURCES},
                         "label": p["labels"][i], "commit_labels": ls,
                         "counts": [{k: c[k] for k in ("found", "add", "add_hit", "rem", "rem_hit", "ctx", "ctx_hit")}
                                    for c in cs],
                         "commits": [s["sha"] for s in p["sigs"]], "grouping": p["grouping"],
                         "error": info.get("error")})
        notes.append({"unit": u["unit"], "status": "measured", "versions": len(p["labels"]),
                      "commits": len(p["sigs"]), "groups": len(p["grouping"])})
    return rows, notes


def measure(units: list[dict], sigs: dict[str, dict], cache: Path, workers: int = 12, log=print,
            only: set[str] | None = None) -> tuple[list[dict], list[dict], dict]:
    fetcher = Fetcher()
    mc = MemberCache(cache / "members.sqlite")
    by_pkg: dict[str, list[dict]] = {}
    for u in units:
        if only is None or u["package"] in only:
            by_pkg.setdefault(u["package"], []).append(u)
    rows, notes = [], []
    with ThreadPoolExecutor(workers) as ex, ThreadPoolExecutor(2 * workers) as vpool:
        futs = {ex.submit(measure_package, pkg, us, sigs, fetcher, cache, mc, vpool): pkg for pkg, us in by_pkg.items()}
        for k, f in enumerate(as_completed(futs), 1):
            pkg = futs[f]
            try:
                r, n = f.result()
            except Exception as e:
                r, n = [], [{"unit": u["unit"], "status": f"failed: {type(e).__name__}: {str(e)[:100]}"}
                            for u in by_pkg[pkg]]
            rows += r
            notes += n
            if k % 50 == 0:
                log(f"  measured {k}/{len(by_pkg)} packages, {fetcher.requests} requests, "
                    f"{fetcher.bytes / 1e6:.0f} MB")
    rows.sort(key=lambda r: (r["unit"], r["order"]))
    notes.sort(key=lambda n: n["unit"])
    return rows, notes, {"requests": fetcher.requests, "bytes": fetcher.bytes}


def write_jsonl(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, sort_keys=True, ensure_ascii=False) + "\n")


def read_jsonl(path: Path) -> list[dict]:
    with open(path, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]
