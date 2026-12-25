from datetime import UTC, datetime

from patchpresence.advisories import COMMIT_URL, Record, build_units, norm_name
from patchpresence.compare import classify, line_of, transitions, unit_verdicts
from patchpresence.pipeline import initial_window, widen

SHA = "a" * 40


def rec(source, id_, aliases, events, commits=(), versions=(), withdrawn=False):
    return Record(source=source, id=id_, aliases=list(aliases), published="", modified="", withdrawn=withdrawn,
                  malicious=False,
                  affected=[{"package": {"ecosystem": "PyPI", "name": "Some_Pkg"},
                             "ranges": [{"type": "ECOSYSTEM", "events": events}], "versions": list(versions)}],
                  commits=list(commits))


def test_commit_urls_and_names():
    assert COMMIT_URL.match(f"https://github.com/o/r/commit/{SHA}").groups() == ("o", "r", SHA)
    assert COMMIT_URL.match(f"https://github.com/o/r/pull/12/commits/{SHA}")
    assert COMMIT_URL.match(f"https://github.com/o/r/commit/{SHA}#diff-1")
    assert not COMMIT_URL.match("https://github.com/o/r/issues/3")
    assert norm_name("Some_Pkg.name") == "some-pkg-name"


def test_units_join_on_aliases():
    ev = [{"introduced": "0"}, {"fixed": "1.2"}]
    records = [rec("pypa", "PYSEC-2024-1", ["CVE-2024-0001"], ev, [("o/r", SHA, "reference")], ["1.0", "1.1"]),
               rec("ghsa", "GHSA-xxxx-yyyy-zzzz", ["CVE-2024-0001"], ev, [("o/r", SHA, "reference")]),
               rec("ghsa", "GHSA-gone-gone-gone", [], ev, withdrawn=True)]
    units, skipped = build_units(records)
    assert skipped["withdrawn"] == 1
    assert len(units) == 1
    u = units[0]
    assert u.package == "some-pkg"
    assert u.ids == {"pypa": ["PYSEC-2024-1"], "ghsa": ["GHSA-xxxx-yyyy-zzzz"]}
    assert u.claims["pypa_versions"] == ["1.0", "1.1"]
    assert u.commits == [{"repo": "o/r", "sha": SHA, "sources": ["pypa", "ghsa"], "how": ["reference"]}]


STRONG_V = {"found": 1, "add": 4, "add_hit": 0, "rem": 4, "rem_hit": 4, "ctx": 0, "ctx_hit": 0}
STRONG_P = {"found": 1, "add": 4, "add_hit": 4, "rem": 4, "rem_hit": 0, "ctx": 0, "ctx_hit": 0}
WEAK_V = {"found": 1, "add": 4, "add_hit": 0, "rem": 0, "rem_hit": 0, "ctx": 4, "ctx_hit": 4}


FIX = {"c1": datetime(2024, 6, 1, tzinfo=UTC)}


def row(order, version, lab, claim, c=None, uploaded="2024-07-01T00:00:00Z"):
    c = c or (STRONG_P if lab == "patched" else STRONG_V)
    return {"unit": "u", "order": order, "version": version, "label": lab, "filename": f"f-{version}", "sha256": "",
            "counts": [c], "commit_labels": [lab], "commits": ["c1"], "upload_time": uploaded,
            "claim_pypa_range": claim, "claim_pypa_versions": None, "claim_ghsa_range": None}


def unit(events):
    return {"u": {"package": "p", "ids": {}, "aliases": [], "commits": [],
                  "claims": {"pypa_range": [{"type": "ECOSYSTEM", "events": events}], "pypa_versions": [],
                             "ghsa_range": []}}}


def test_line_and_kinds():
    assert line_of("4.2.24") == (0, 4, 2) and line_of("5") == (0, 5, 0)
    ev = [{"introduced": "0"}, {"fixed": "1.2.3"}, {"introduced": "2.0"}, {"fixed": "2.0.5"}]
    rows = classify(unit(ev), [
        row(0, "1.2.1", "vulnerable", True),
        row(1, "1.2.2", "patched", True),         # the fix is already in a version said to be affected
        row(2, "1.2.3", "patched", False),
        row(3, "1.3.0", "vulnerable", False, uploaded="2024-05-01T00:00:00Z"),   # line 1.3 has no boundary
        row(4, "2.0rc1", "vulnerable", False),    # pre-release left out by "introduced: 2.0"
        row(5, "2.0.4", "vulnerable", True),
        row(6, "2.0.5", "vulnerable", False),     # said fixed, file not fixed (same line as the boundary)
        row(7, "2.0.6", "patched", False)], FIX)
    assert [r["cmp_pypa_range"] for r in rows] == ["agree", "alarm_fixed_earlier", "agree", "missed_line",
                                                   "missed_prerelease", "agree", "missed_fixed", "agree"]
    assert all(r["conf_pypa_range"] for r in rows if r["cmp_pypa_range"] not in (None, "agree"))
    v = unit_verdicts(rows)["u"]["pypa_range"]
    assert v["primary"] == "missed_fixed"
    assert v["kinds"] == ["missed_fixed", "alarm_fixed_earlier", "missed_line", "missed_prerelease"]
    assert transitions(rows) == ["1.2.2", "2.0.6"]


def test_unconfirmed_miss():
    ev = [{"introduced": "0"}, {"fixed": "1.0.1"}]
    # vulnerable-looking, uploaded after the fix was written, and the fix never shows up in the line
    rows = classify(unit(ev), [row(0, "1.0.0", "vulnerable", True), row(1, "1.0.1", "vulnerable", False)], FIX)
    assert rows[1]["cmp_pypa_range"] == "missed_fixed" and rows[1]["conf_pypa_range"] is False
    assert unit_verdicts(rows)["u"]["pypa_range"] == {"primary": "unconfirmed", "kinds": [],
                                                      "unconfirmed": ["missed_fixed"]}


def test_regression_start_and_later_change():
    ev = [{"introduced": "0"}, {"fixed": "3.0.3"}]
    rows = classify(unit(ev), [
        row(0, "3.0.0", "patched", True),         # predates the vulnerable code (a later regression removed it)
        row(1, "3.0.1", "vulnerable", True),
        row(2, "3.0.2", "vulnerable", True),
        row(3, "3.0.3", "patched", False),
        row(4, "3.0.4", "vulnerable", False, WEAK_V),   # after the fix: a later change, not a miss
        row(5, "3.0.5", "vulnerable", False)], FIX)
    assert [r["cmp_pypa_range"] for r in rows] == ["alarm_start", "agree", "agree", "agree", None, None]
    assert [r["later_change"] for r in rows] == [False, False, False, False, True, True]
    assert [r["label_final"] for r in rows][-2:] == ["unclear", "unclear"]


def test_windows():
    claimed = [{"pypa_range": x, "pypa_versions": None, "ghsa_range": None} for x in [True] * 10 + [False] * 10]
    assert initial_window(claimed) == set(range(4, 16))
    labels = {i: "vulnerable" for i in range(4, 16)}
    assert widen(set(range(4, 16)), labels, 20) == set(range(16, 20))
