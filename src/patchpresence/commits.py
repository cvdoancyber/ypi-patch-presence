"""Fixing commits: fetch each one by hash with its parent only, and turn it into a patch signature."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

from .signature import file_signature, informative_size, shipped

MAX_FILES = 400          # larger commits are merges of whole branches, not fixes
MAX_BYTES = 2_000_000    # skip a single file larger than this (generated or minified)


def _git(repo_dir: Path, *args: str, input: bytes | None = None, timeout: int = 300) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(repo_dir), *args], input=input, capture_output=True, timeout=timeout,
                          env={**os.environ, "GIT_TERMINAL_PROMPT": "0"})


def repo_dir(cache: Path, repo: str) -> Path:
    d = cache / repo.replace("/", "__")
    if not (d / "HEAD").exists():
        d.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "init", "-q", "--bare", str(d)], check=True, capture_output=True)
        for k, v in (("remote.origin.url", f"https://github.com/{repo}"), ("remote.origin.promisor", "true"),
                     ("remote.origin.partialclonefilter", "blob:none"), ("extensions.partialclone", "origin"),
                     ("core.repositoryformatversion", "1"), ("gc.auto", "0")):
            _git(d, "config", k, v)
    return d


def _fetched(d: Path) -> set[str]:
    p = d / "fetched.txt"
    return set(p.read_text().split()) if p.exists() else set()


def _fetch_heads(d: Path) -> set[str]:
    p = d / "FETCH_HEAD"
    if not p.exists():
        return set()
    return {line.split("\t", 1)[0] for line in p.read_text().splitlines() if line.strip()}


def fetch(cache: Path, repo: str, shas: list[str]) -> dict[str, str]:
    """Fetch commits with depth 2 (the commit and its parents) and no file contents.

    Returns sha -> "ok" or an error message. A commit is never looked up before it is fetched: in a partial
    clone that lookup would make git fetch the commit's whole history on its own.
    """
    d = repo_dir(cache, repo)
    have = _fetched(d)
    status = {s: "ok" for s in shas if s in have}
    missing = [s for s in shas if s not in have]
    errors: dict[str, str] = {}
    batches = [missing] if missing else []
    for i, batch in enumerate(batches):
        cp = _git(d, "fetch", "-q", "--depth", "2", "--filter=blob:none", "origin", *batch, timeout=900)
        got = _fetch_heads(d) & set(batch) if cp.returncode == 0 else set()
        for s in got:
            status[s] = "ok"
        rest = [s for s in batch if s not in got]
        if rest and len(batch) > 1 and i == 0:
            batches.extend([s] for s in rest)           # one at a time, so one bad hash does not sink the rest
        else:
            err = cp.stderr.decode("utf-8", "replace").strip().splitlines()
            for s in rest:
                errors[s] = "fetch failed: " + (err[-1][:200] if err else "unknown")
    for s in missing:
        if s not in status:
            status[s] = errors.get(s, "fetch failed: unknown")
    ok = [s for s, v in status.items() if v == "ok"]
    if set(ok) - have:
        (d / "fetched.txt").write_text("\n".join(sorted(have | set(ok))) + "\n")
    return status


def _cat(d: Path, specs: list[str]) -> dict[str, bytes | None]:
    """Contents of many <rev>:<path> objects through one cat-file process (missing blobs are fetched lazily)."""
    out: dict[str, bytes | None] = {}
    if not specs:
        return out
    cp = _git(d, "cat-file", "--batch", input=("\n".join(specs) + "\n").encode(), timeout=900)
    data, i = cp.stdout, 0
    for spec in specs:
        nl = data.index(b"\n", i)
        header = data[i:nl].decode("utf-8", "replace")
        i = nl + 1
        if header.endswith(" missing") or header.endswith(" ambiguous"):
            out[spec] = None
            continue
        size = int(header.rsplit(" ", 1)[1])
        out[spec] = data[i:i + size]
        i += size + 1
    return out


def signature(cache: Path, repo: str, sha: str) -> dict:
    """The patch signature of one fetched commit, diffed against its first parent."""
    d = repo_dir(cache, repo)
    res = {"repo": repo, "sha": sha, "status": "ok", "files": [], "changed": 0, "shipped": 0}
    dates = _git(d, "log", "-1", "--format=%aI%n%cI", sha).stdout.decode().split()
    if len(dates) == 2:
        res["authored"], res["committed"] = dates
    parent = _git(d, "rev-parse", "--verify", "-q", f"{sha}^1").stdout.decode().strip()
    if not parent:
        res["status"] = "no parent"
        return res
    ns = _git(d, "diff", "--no-renames", "--name-status", "-z", parent, sha)
    if ns.returncode != 0:
        res["status"] = "diff failed"
        return res
    fields = ns.stdout.decode("utf-8", "replace").split("\0")
    changes = [(fields[k][0], fields[k + 1]) for k in range(0, len(fields) - 1, 2) if fields[k]]
    res["changed"] = len(changes)
    if len(changes) > MAX_FILES:
        res["status"] = "too many files"
        return res
    keep = [(st, p) for st, p in changes if shipped(p)]
    res["shipped"] = len(keep)
    if not keep:
        res["status"] = "no shipped file changed"
        return res
    paths = [p for _, p in keep]
    # one diff call prefetches the missing blobs in a batch, then gives the hunks for the context lines
    diff = _git(d, "diff", "--no-renames", "--no-color", "-U3", parent, sha, "--", *paths, timeout=900)
    per_file = _split_diff(diff.stdout.decode("utf-8", "replace"))
    specs = []
    for st, p in keep:
        if st != "A":
            specs.append(f"{parent}:{p}")
        if st != "D":
            specs.append(f"{sha}:{p}")
    blobs = _cat(d, specs)
    for st, p in keep:
        pre = blobs.get(f"{parent}:{p}") if st != "A" else b""
        post = blobs.get(f"{sha}:{p}") if st != "D" else b""
        if pre is None or post is None or len(pre) > MAX_BYTES or len(post) > MAX_BYTES:
            continue
        sig = file_signature(p, pre.decode("utf-8", "replace") if st != "A" else None,
                             post.decode("utf-8", "replace") if st != "D" else None, per_file.get(p, ""))
        if sig["add"] or sig["rem"]:
            res["files"].append(sig)
    if not informative_size(res["files"]):
        res["status"] = "no informative line"
    return res


def _split_diff(text: str) -> dict[str, str]:
    out, cur, buf = {}, None, []
    for line in text.splitlines():
        if line.startswith("diff --git "):
            if cur is not None:
                out[cur] = "\n".join(buf)
            buf = [line]
            cur = None
            continue
        if line.startswith("+++ b/"):
            cur = line[6:]
        elif line.startswith("--- a/") and cur is None:
            cur = line[6:]
        buf.append(line)
    if cur is not None:
        out[cur] = "\n".join(buf)
    return out
