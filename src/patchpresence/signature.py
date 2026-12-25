"""Patch signatures: what a fixing commit changes, in a form that can be looked up in any copy of the file.

A line is normalised by collapsing all white space (re-indentation and CRLF do not matter) and blank lines
are dropped. The unit of comparison is a pair of consecutive normalised lines, so a one-line fix such as an
added ``self.check_alias(alias)`` is recognised by its position even when the same line already occurs
elsewhere in the file, and an insertion also leaves evidence on the vulnerable side: the pair of lines it
separated. For each changed file the signature keeps, as 8-byte BLAKE2b hashes (no source code is kept):

* ``add``: line pairs of the fixed file that the vulnerable file does not contain at all,
* ``rem``: line pairs of the vulnerable file that the fixed file does not contain at all,
* ``ctx``: unchanged single lines next to the change that occur exactly once in both files,

restricted to pairs with at least one informative line (8 characters or more, at least 5 letters or digits).
Files that never reach an installed package (tests, documentation, change logs, build files) are left out.
"""

from __future__ import annotations

import hashlib
import re
from collections import Counter
from pathlib import PurePosixPath

SHIPPED_SUFFIXES = {".py", ".pyi", ".pyx", ".pxd", ".pxi", ".html", ".htm", ".js", ".mjs", ".jinja", ".jinja2",
                    ".j2", ".tmpl", ".tpl", ".xml", ".json", ".yaml", ".yml", ".txt", ".cfg", ".ini"}
SKIP_DIRS = {"test", "tests", "testing", "unittests", "testsuite", "test_data", "testdata", "doc", "docs",
             "documentation", "examples", "example", "benchmarks", "benchmark", ".github", ".circleci", "ci",
             "changelog.d", "changes", "newsfragments", "news", "releasenotes", "release-notes", "requirements"}
SKIP_FILES = {"setup.py", "setup.cfg", "pyproject.toml", "tox.ini", "noxfile.py", "conftest.py", "manifest.in",
              "requirements.txt", "dev-requirements.txt", "makefile", "pytest.ini", "mkdocs.yml",
              ".pre-commit-config.yaml", "package.json", "package-lock.json", "yarn.lock"}
SKIP_STEMS = re.compile(r"^(changelog|changes|history|news|release[-_]?notes|authors|contributors|readme|"
                        r"security|license|copying|notice|todo)", re.I)
TEST_FILE = re.compile(r"(^test_.*\.py$|^.*_tests?\.py$|^tests?\.py$)", re.I)


def shipped(path: str) -> bool:
    """Could this repository file be part of an installed package?"""
    p = PurePosixPath(path)
    name = p.name.lower()
    if p.suffix.lower() not in SHIPPED_SUFFIXES or name in SKIP_FILES or SKIP_STEMS.match(name):
        return False
    if TEST_FILE.match(name):
        return False
    return not any(part.lower() in SKIP_DIRS for part in p.parts[:-1])


def norm(line: str) -> str:
    return " ".join(line.split())


def informative(n: str) -> bool:
    return len(n) >= 8 and sum(ch.isalnum() for ch in n) >= 5


def h(n: str) -> str:
    return hashlib.blake2b(n.encode("utf-8", "replace"), digest_size=8).hexdigest()


def pair_key(a: str, b: str) -> str:
    return h("\x02" + a + "\n" + b)


def lines(text: str) -> list[str]:
    return [n for n in (norm(x) for x in text.splitlines()) if n]


def pairs(ls: list[str]) -> dict[str, tuple[str, str]]:
    """Informative pairs of consecutive normalised lines, by hash."""
    return {pair_key(a, b): (a, b) for a, b in zip(ls, ls[1:], strict=False) if informative(a) or informative(b)}


def file_hashes(text: str) -> set[str]:
    """Everything a signature can be looked up against in one file: single lines and line pairs."""
    ls = lines(text)
    return {h(n) for n in ls} | {pair_key(a, b) for a, b in zip(ls, ls[1:], strict=False)}


def context_lines(diff: str) -> list[str]:
    """Unchanged lines inside the hunks of a unified diff for one file."""
    out = []
    in_hunk = False
    for line in diff.splitlines():
        if line.startswith("@@"):
            in_hunk = True
            continue
        if not in_hunk or line.startswith(("+++", "---", "diff --git", "index ")):
            continue
        if line.startswith(" "):
            out.append(norm(line[1:]))
    return out


def file_signature(path: str, pre: str | None, post: str | None, diff: str = "") -> dict:
    """Signature of one changed file; ``pre`` is None for an added file, ``post`` for a deleted one."""
    la, lb = lines(pre or ""), lines(post or "")
    pa, pb = pairs(la), pairs(lb)
    ca, cb = Counter(la), Counter(lb)
    add = sorted(set(pb) - set(pa))
    rem = sorted(set(pa) - set(pb))
    ctx = sorted({h(n) for n in context_lines(diff) if informative(n) and ca.get(n) == 1 and cb.get(n) == 1})
    return {"path": path, "add": add, "rem": rem, "ctx": ctx}


def informative_size(sig_files: list[dict]) -> int:
    return sum(len(f["add"]) + len(f["rem"]) for f in sig_files)
