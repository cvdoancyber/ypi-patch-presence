"""Manual review: a blind, stratified sample of verdicts and a compact view of each case.

A case is one (unit, release) pair. The view shows the hunks of the fixing commit and, for each hunk, the
window of the released file that best matches it, but not the label, the claim or the verdict, so that the
reviewer decides "is the fix in this release?" from the code alone. The judgements are stored in
``results/manual_review.csv`` and joined with the verdicts afterwards.
"""

from __future__ import annotations

import difflib
import random
import sqlite3
import subprocess
import zlib
from pathlib import Path

from .signature import norm, shipped

STRATA = {"missed_fixed": 12, "alarm_fixed_earlier": 12, "missed_line": 6, "missed_start": 6, "agree_patched": 4,
          "agree_vulnerable": 4}


def sample(rows: list[dict], verdicts: dict, seed: int = 7, sizes: dict[str, int] | None = None) -> list[dict]:
    """One case per sampled unit, drawn per stratum; the release is the flagged one nearest the boundary."""
    sizes = sizes or STRATA
    rng = random.Random(seed)
    by_unit: dict[str, list[dict]] = {}
    for r in rows:
        by_unit.setdefault(r["unit"], []).append(r)
    cases, used = [], set()
    for stratum, n in sizes.items():
        pool = []
        for unit, rs in sorted(by_unit.items()):
            if unit in used:
                continue
            rs = sorted(rs, key=lambda r: r["order"])
            if stratum.startswith("agree"):
                want = stratum.split("_")[1]
                if not all(x.get("primary") == "consistent" for x in verdicts.get(unit, {}).values()):
                    continue
                hits = [r for r in rs if r["label_final"] == want and r.get("cmp_ghsa_range") == "agree"]
                if hits:
                    pool.append((unit, hits[-1] if want == "vulnerable" else hits[0], []))
                continue
            srcs = [s for s, x in verdicts.get(unit, {}).items() if stratum in x["kinds"]]
            if not srcs:
                continue
            hits = [r for r in rs if any(r.get(f"cmp_{s}") == stratum and r.get(f"conf_{s}") for s in srcs)]
            if hits:
                # nearest the boundary: the last flagged miss, the first flagged alarm
                pool.append((unit, hits[0] if stratum.startswith("alarm") else hits[-1], srcs))
        for unit, r, srcs in rng.sample(pool, min(n, len(pool))):
            used.add(unit)
            cases.append({"stratum": stratum, "unit": unit, "version": r["version"], "sha256": r["sha256"],
                          "label": r["label_final"], "sources": srcs})
    rng.shuffle(cases)
    for i, c in enumerate(cases, 1):
        c["case"] = f"C{i:02d}"
    return sorted(cases, key=lambda c: c["case"])


def _git(git_cache: Path, repo: str, *args: str) -> str:
    d = git_cache / repo.replace("/", "__")
    return subprocess.run(["git", "-C", str(d), *args], capture_output=True).stdout.decode("utf-8", "replace")


def _hunks(diff: str) -> list[tuple[list[str], list[str]]]:
    """(pre lines, post lines) per hunk, with context."""
    out, pre, post, on = [], [], [], False
    for line in diff.splitlines():
        if line.startswith("@@"):
            if on:
                out.append((pre, post))
            pre, post, on = [], [], True
            continue
        if not on or line.startswith(("+++", "---")):
            continue
        tag, body = line[:1], line[1:]
        if tag in (" ", "-"):
            pre.append(body)
        if tag in (" ", "+"):
            post.append(body)
    if on:
        out.append((pre, post))
    return out


def _window(text: str, pre: list[str], post: list[str], pad: int = 4) -> list[str]:
    """The part of the released file that corresponds to one hunk.

    Anchored on the hunk's unchanged lines when one of them occurs exactly once in the file, else on the best
    fuzzy match of the hunk's lines.
    """
    lines = text.splitlines()
    normed = [norm(x) for x in lines]
    common = [norm(x) for x in pre if x in post and len(norm(x)) >= 8]
    for anchor in common:
        idx = [i for i, n in enumerate(normed) if n == anchor]
        if len(idx) == 1:
            k = pre.index(next(x for x in pre if norm(x) == anchor))
            start = max(0, idx[0] - k - pad)
            end = min(len(lines), start + max(len(pre), len(post)) + 2 * pad)
            return [f"{i + 1:5d}  {lines[i]}" for i in range(start, end)]
    best, where = 0.0, 0
    target = [norm(x) for x in pre + post if norm(x)]
    span = max(len(pre), len(post))
    for i in range(0, max(1, len(lines) - span + 1)):
        block = normed[i:i + span]
        score = difflib.SequenceMatcher(None, block, target, autojunk=False).ratio() if block else 0.0
        if score > best:
            best, where = score, i
    lo, hi = max(0, where - pad), min(len(lines), where + span + pad)
    return [f"{k + 1:5d}  {lines[k]}" for k in range(lo, hi)]


def view(case: dict, unit: dict, sigs: dict, git_cache: Path, members_db: Path, max_hunks: int = 2,
         max_lines: int = 16) -> str:
    """The text a reviewer reads for one case (no label, claim or verdict)."""
    db = sqlite3.connect(members_db)
    out = [f"### {case['case']}  {unit['package']} {case['version']}"]
    for c in unit["commits"]:
        sig = sigs.get(f"{c['repo']}@{c['sha']}")
        if not sig or sig.get("status") != "ok":
            continue
        parent = _git(git_cache, c["repo"], "rev-parse", f"{c['sha']}^1").strip()
        for f in sig["files"]:
            if not shipped(f["path"]):
                continue
            row = db.execute("select member, content from member where sha256=? and repo_path=?",
                             (case["sha256"], f["path"])).fetchone()
            if not row or not row[1]:
                out.append(f"-- {c['sha'][:10]} {f['path']}: not in this release")
                continue
            text = zlib.decompress(row[1]).decode("utf-8", "replace")
            diff = _git(git_cache, c["repo"], "diff", "-U2", parent, c["sha"], "--", f["path"])
            # the hunk that changes the most informative lines, preferring one that removes code
            def weight(h):
                gone = [x for x in h[0] if x not in h[1] and len(norm(x)) >= 8]
                new = [x for x in h[1] if x not in h[0] and len(norm(x)) >= 8]
                return (bool(gone), len(gone) + len(new))
            hunks = sorted(_hunks(diff), key=weight, reverse=True)[:max_hunks]
            out.append(f"-- commit {c['sha'][:10]} {f['path']}  ->  release member {row[0]}")
            for pre, post in hunks:
                sm = difflib.unified_diff(pre, post, lineterm="", n=1)
                body = [x for x in sm if not x.startswith(("---", "+++"))][:max_lines]
                out.append("   fix:")
                out += ["     " + x for x in body]
                out.append("   release:")
                out += ["     " + x for x in _window(text, pre, post)[:max_lines + 6]]
    return "\n".join(out)
