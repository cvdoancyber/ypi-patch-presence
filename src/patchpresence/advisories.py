"""Advisories for PyPI packages from the PyPA Advisory Database and the GitHub Advisory Database.

Both databases publish OSV records (PyPA as YAML, GitHub as JSON). Records about the same vulnerability are
joined through their identifiers and aliases (PYSEC-, GHSA-, CVE-). For every vulnerability and package the
study keeps three claims about which versions are affected:

* ``pypa_range``: the ECOSYSTEM ranges of the PyPA record,
* ``pypa_versions``: the explicit version list of the PyPA record (OSV enumerates it from git tags),
* ``ghsa_range``: the ECOSYSTEM ranges of the GitHub-reviewed record,

and every fixing commit that either record names, from GIT ranges or from commit links.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

COMMIT_URL = re.compile(
    r"^https?://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/(?:pull/\d+/)?commits?/([0-9a-fA-F]{7,40})(?:[/?#.].*)?$")
REPO_URL = re.compile(r"^https?://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$")


def norm_name(name: str) -> str:
    """PEP 503 normalised project name."""
    return re.sub(r"[-_.]+", "-", name).lower()


def norm_repo(owner: str, repo: str) -> str:
    return f"{owner}/{repo.removesuffix('.git')}".lower()


@dataclass
class Record:
    source: str                     # "pypa" or "ghsa"
    id: str
    aliases: list[str]
    published: str
    modified: str
    withdrawn: bool
    malicious: bool
    affected: list[dict]            # OSV affected entries whose ecosystem is PyPI
    commits: list[tuple[str, str, str]]   # (owner/repo, sha, how it was found)
    short_commits: int = 0          # commit links with an abbreviated hash (cannot be fetched by hash)


def _commits(rec: dict) -> tuple[list[tuple[str, str, str]], int]:
    out, short = [], 0
    for a in rec.get("affected") or []:
        for r in a.get("ranges") or []:
            if r.get("type") != "GIT":
                continue
            m = REPO_URL.match(str(r.get("repo") or ""))
            if not m:
                continue
            for e in r.get("events") or []:
                sha = str(e.get("fixed") or "")
                if re.fullmatch(r"[0-9a-f]{40}", sha):
                    out.append((norm_repo(*m.groups()), sha, "git-range"))
    for ref in rec.get("references") or []:
        m = COMMIT_URL.match(str(ref.get("url") or "").strip())
        if not m:
            continue
        owner, repo, sha = m.groups()
        if len(sha) < 40:
            short += 1
            continue
        out.append((norm_repo(owner, repo), sha.lower(), "reference"))
    seen, uniq = set(), []
    for c in out:
        if c[:2] not in seen:
            seen.add(c[:2])
            uniq.append(c)
    return uniq, short


def _record(source: str, rec: dict) -> Record:
    commits, short = _commits(rec)
    aliases = [str(a) for a in rec.get("aliases") or []]
    summary = str(rec.get("summary") or "")
    return Record(
        source=source, id=str(rec["id"]), aliases=aliases, published=str(rec.get("published") or ""),
        modified=str(rec.get("modified") or ""), withdrawn=bool(rec.get("withdrawn")),
        malicious=any(a.startswith("MAL-") for a in aliases) or summary.lower().startswith("malicious code in"),
        affected=[a for a in rec.get("affected") or [] if (a.get("package") or {}).get("ecosystem") == "PyPI"],
        commits=commits, short_commits=short)


def load_pypa(root: Path) -> list[Record]:
    out = []
    for f in sorted(Path(root, "vulns").rglob("*.yaml")):
        out.append(_record("pypa", yaml.safe_load(f.read_text(encoding="utf-8"))))
    return out


def load_ghsa(root: Path) -> list[Record]:
    out = []
    for f in sorted(Path(root, "advisories", "github-reviewed").rglob("GHSA-*.json")):
        rec = json.loads(f.read_text(encoding="utf-8"))
        if any((a.get("package") or {}).get("ecosystem") == "PyPI" for a in rec.get("affected") or []):
            out.append(_record("ghsa", rec))
    return out


@dataclass
class Unit:
    """One vulnerability in one PyPI package, with every claim and every fixing commit about it."""
    unit: str                       # stable key: "<package>:<smallest id>"
    package: str
    ids: dict[str, list[str]]       # source -> record ids
    aliases: list[str]
    claims: dict[str, list]         # pypa_range, pypa_versions, ghsa_range
    commits: list[dict] = field(default_factory=list)   # {repo, sha, sources: [...], how: [...]}
    short_commits: int = 0


class _UF:
    def __init__(self):
        self.p: dict[str, str] = {}

    def find(self, x: str) -> str:
        self.p.setdefault(x, x)
        while self.p[x] != x:
            self.p[x] = self.p[self.p[x]]
            x = self.p[x]
        return x

    def union(self, a: str, b: str) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.p[max(ra, rb)] = min(ra, rb)


def build_units(records: list[Record]) -> tuple[list[Unit], dict]:
    """Join records into units; returns the units and counts of what was left out and why."""
    skipped = {"withdrawn": 0, "malicious": 0}
    keep = []
    for r in records:
        if r.withdrawn:
            skipped["withdrawn"] += 1
        elif r.malicious:
            skipped["malicious"] += 1
        else:
            keep.append(r)
    uf = _UF()
    for r in keep:
        for a in r.aliases:
            if re.match(r"^(CVE|GHSA|PYSEC)-", a):
                uf.union(r.id, a)
        uf.find(r.id)
    groups: dict[tuple[str, str], list[tuple[Record, dict]]] = {}
    for r in keep:
        for a in r.affected:
            pkg = norm_name(a["package"]["name"])
            groups.setdefault((uf.find(r.id), pkg), []).append((r, a))
    units = []
    for (_, pkg), members in sorted(groups.items(), key=lambda kv: (kv[0][1], kv[0][0])):
        ids: dict[str, list[str]] = {"pypa": [], "ghsa": []}
        aliases: set[str] = set()
        claims: dict[str, list] = {"pypa_range": [], "pypa_versions": [], "ghsa_range": []}
        commits: dict[tuple[str, str], dict] = {}
        short = 0
        for r, a in members:
            if r.id not in ids[r.source]:
                ids[r.source].append(r.id)
            aliases.update([r.id, *r.aliases])
            eco = [rg for rg in a.get("ranges") or [] if rg.get("type") == "ECOSYSTEM"]
            if r.source == "pypa":
                claims["pypa_range"] += eco
                claims["pypa_versions"] += [str(v) for v in a.get("versions") or []]
            else:
                claims["ghsa_range"] += eco
            for repo, sha, how in r.commits:
                c = commits.setdefault((repo, sha), {"repo": repo, "sha": sha, "sources": [], "how": []})
                if r.source not in c["sources"]:
                    c["sources"].append(r.source)
                if how not in c["how"]:
                    c["how"].append(how)
            short += r.short_commits
        first = min(i for v in ids.values() for i in v)
        units.append(Unit(unit=f"{pkg}:{first}", package=pkg, ids={k: sorted(v) for k, v in ids.items()},
                          aliases=sorted(aliases), claims=claims,
                          commits=sorted(commits.values(), key=lambda c: (c["repo"], c["sha"])), short_commits=short))
    return units, skipped
