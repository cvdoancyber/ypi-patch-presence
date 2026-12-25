"""Released files on PyPI: project metadata, the one file per version that is inspected, and reading single
members of that file without downloading all of it.

A wheel is a zip archive, so its central directory and any member can be read with HTTP range requests: a
few kilobytes per version instead of the whole file. A source distribution in tar.gz is streamed and the
stream is closed as soon as every wanted member has been read. PyPI files never change once uploaded and
their SHA-256 is part of the metadata, so every measurement names the exact bytes it was made on.
"""

from __future__ import annotations

import io
import json
import tarfile
import threading
import time
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

import requests

from .osv import parse

PYPI = "https://pypi.org/pypi"
UA = "pypi-patch-presence/0.1 (research; artifact-level verification of advisory version ranges)"
MAX_SDIST = 60_000_000


class Fetcher:
    """HTTP with retries, one session per thread, and a byte counter."""

    def __init__(self):
        self.local = threading.local()
        self.bytes = 0
        self.requests = 0
        self.lock = threading.Lock()

    @property
    def session(self) -> requests.Session:
        s = getattr(self.local, "s", None)
        if s is None:
            s = requests.Session()
            s.headers["User-Agent"] = UA
            self.local.s = s
        return s

    def get(self, url: str, headers: dict | None = None, stream: bool = False, timeout: int = 60):
        last = None
        for attempt in range(4):
            try:
                r = self.session.get(url, headers=headers or {}, stream=stream, timeout=timeout)
                if r.status_code in (429, 500, 502, 503, 504):
                    last = RuntimeError(f"HTTP {r.status_code}")
                    time.sleep(2 ** attempt)
                    continue
                with self.lock:
                    self.requests += 1
                    if not stream:
                        self.bytes += len(r.content)
                return r
            except requests.RequestException as e:
                last = e
                time.sleep(2 ** attempt)
        raise RuntimeError(f"GET {url} failed: {last}")


@dataclass
class Dist:
    version: str
    filename: str
    url: str
    sha256: str
    size: int
    kind: str           # "wheel" | "sdist-zip" | "sdist-tar"
    upload_time: str
    yanked: bool


def project(fetcher: Fetcher, cache: Path, name: str) -> dict | None:
    """PyPI JSON metadata of a project, cached on disk (None when the project does not exist)."""
    p = cache / "projects" / f"{name}.json"
    if p.exists():
        d = json.loads(p.read_text())
        return d or None
    r = fetcher.get(f"{PYPI}/{name}/json")
    p.parent.mkdir(parents=True, exist_ok=True)
    if r.status_code == 404:
        p.write_text("{}")
        return None
    r.raise_for_status()
    d = r.json()
    keep = {"info": {k: d["info"].get(k) for k in ("name", "project_urls", "home_page")},
            "releases": {v: [{k: f.get(k) for k in ("filename", "url", "packagetype", "size", "upload_time_iso_8601",
                                                   "yanked", "digests", "python_version")} for f in files]
                         for v, files in d.get("releases", {}).items()}}
    p.write_text(json.dumps(keep))
    return keep


def _rank(f: dict) -> tuple | None:
    fn = f["filename"]
    low = fn.lower()
    if low.endswith(".whl"):
        pure = low.endswith("-none-any.whl")
        tags = low[:-4].split("-")[-3:]
        py3 = tags[0].startswith(("cp3", "py3"))
        return (0, 0 if pure else 1, 0 if "x86_64" in tags[-1] else 1, 0 if py3 else 1, fn)
    if low.endswith((".tar.gz", ".tgz", ".tar.bz2", ".tar.xz")):
        return (1, 0, 0, 0, fn)
    if low.endswith(".zip"):
        return (2, 0, 0, 0, fn)
    return None


def choose(version: str, files: list[dict]) -> Dist | None:
    """The file inspected for a version: a pure wheel, else another wheel, else the source distribution."""
    ranked = sorted((r, f) for f in files if (r := _rank(f)) is not None)
    if not ranked:
        return None
    r, f = ranked[0]
    kind = "wheel" if r[0] == 0 else ("sdist-tar" if r[0] == 1 else "sdist-zip")
    return Dist(version=version, filename=f["filename"], url=f["url"],
                sha256=(f.get("digests") or {}).get("sha256", ""), size=int(f.get("size") or 0), kind=kind,
                upload_time=f.get("upload_time_iso_8601") or "", yanked=bool(f.get("yanked")))


def releases(meta: dict) -> list[Dist]:
    """One inspected file per release, in PEP 440 order; releases with no usable file or version are dropped."""
    out = []
    for v, files in meta.get("releases", {}).items():
        if parse(v) is None or not files:
            continue
        d = choose(v, files)
        if d is not None:
            out.append(d)
    return sorted(out, key=lambda d: parse(d.version))


class RemoteFile(io.RawIOBase):
    """A read-only, seekable view of a remote file that fetches 64 KiB blocks with HTTP range requests."""

    BLOCK = 1 << 16

    def __init__(self, fetcher: Fetcher, url: str, size: int):
        self.f, self.url, self.size, self.pos, self.blocks = fetcher, url, size, 0, {}

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self.pos

    def seek(self, offset: int, whence: int = 0) -> int:
        self.pos = {0: offset, 1: self.pos + offset, 2: self.size + offset}[whence]
        return self.pos

    def _load(self, first: int, last: int) -> None:
        need = [b for b in range(first, last + 1) if b not in self.blocks]
        while need:
            run = [need.pop(0)]
            while need and need[0] == run[-1] + 1:
                run.append(need.pop(0))
            start, end = run[0] * self.BLOCK, min((run[-1] + 1) * self.BLOCK, self.size) - 1
            r = self.f.get(self.url, headers={"Range": f"bytes={start}-{end}"})
            if r.status_code != 206:
                raise RuntimeError(f"range request answered {r.status_code}")
            data = r.content
            for i, b in enumerate(run):
                self.blocks[b] = data[i * self.BLOCK:(i + 1) * self.BLOCK]

    def read(self, n: int = -1) -> bytes:
        if n is None or n < 0:
            n = self.size - self.pos
        end = min(self.pos + n, self.size)
        if end <= self.pos:
            return b""
        first, last = self.pos // self.BLOCK, (end - 1) // self.BLOCK
        self._load(first, last)
        buf = b"".join(self.blocks[b] for b in range(first, last + 1))
        off = self.pos - first * self.BLOCK
        out = buf[off:off + (end - self.pos)]
        self.pos = end
        return out

    def readinto(self, b) -> int:
        data = self.read(len(b))
        b[:len(data)] = data
        return len(data)


def match_members(repo_path: str, members: list[str]) -> str | None:
    """The member of a released file that corresponds to a repository path (longest unique path suffix)."""
    parts = PurePosixPath(repo_path).parts
    for k in range(len(parts), 0, -1):
        suf = "/".join(parts[-k:])
        cands = [m for m in members if m == suf or m.endswith("/" + suf)]
        cands = [m for m in cands if not any(p in ("tests", "test") for p in PurePosixPath(m).parts[:-1])] or cands
        if len(cands) == 1:
            return cands[0]
        if len(cands) > 1:
            if k >= 2:
                return min(cands, key=lambda m: (m.count("/"), m))
            return None
    return None


def read_members(fetcher: Fetcher, dist: Dist, repo_paths: list[str]) -> tuple[list[str], dict[str, tuple[str, bytes]]]:
    """Member list of a released file and the contents of the members matching the given repository paths."""
    found: dict[str, tuple[str, bytes]] = {}
    if dist.kind in ("wheel", "sdist-zip"):
        with zipfile.ZipFile(RemoteFile(fetcher, dist.url, dist.size)) as z:
            members = [i.filename for i in z.infolist() if not i.is_dir()]
            for p in repo_paths:
                m = match_members(p, members)
                if m is not None:
                    found[p] = (m, z.read(m))
        return members, found
    if dist.size > MAX_SDIST:
        raise RuntimeError("source distribution too large")
    r = fetcher.get(dist.url, stream=True, timeout=120)
    r.raise_for_status()
    members, wanted = [], {}
    raw = r.raw
    raw.decode_content = False
    counted = _Counting(raw)
    try:
        with tarfile.open(fileobj=counted, mode="r|*") as tf:
            for ti in tf:
                if not ti.isfile():
                    continue
                members.append(ti.name)
                # in a stream the member list is not known in advance: take the first member whose path
                # ends with the repository path minus its leading component(s); read it once
                hits = [p for p in repo_paths if p not in found and _tar_candidate(p, ti.name)]
                if hits:
                    fh = tf.extractfile(ti)
                    if fh is not None:
                        data = fh.read()
                        for p in hits:
                            wanted[p] = (ti.name, data)
                            found[p] = wanted[p]
                if len(found) == len(repo_paths):
                    break
    finally:
        with fetcher.lock:
            fetcher.bytes += counted.n
        r.close()
    return members, found


def _tar_candidate(repo_path: str, member: str) -> bool:
    parts = PurePosixPath(repo_path).parts
    mparts = PurePosixPath(member).parts[1:]          # drop the "<name>-<version>/" directory
    if any(p in ("tests", "test") for p in mparts[:-1]):
        return False
    for k in range(len(parts), max(len(parts) - 3, 1) - 1, -1):
        if k >= 2 or len(parts) == 1:
            if tuple(mparts[-k:]) == tuple(parts[-k:]) and len(mparts) >= k:
                return True
    return False


class _Counting(io.RawIOBase):
    def __init__(self, raw):
        self.raw, self.n = raw, 0

    def readable(self) -> bool:
        return True

    def readinto(self, b) -> int:
        data = self.raw.read(len(b))
        self.n += len(data)
        b[:len(data)] = data
        return len(data)
