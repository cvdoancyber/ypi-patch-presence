"""Is a fix present in one released file? Counting signature lines and turning the counts into a label.

For each fixing commit and each version the counts are summed over the commit's files that could be matched
in the released file:

* A = share of added lines present, R = share of removed lines present, C = share of context lines present.

Labels (thresholds fixed before the measurement; ``sensitivity`` in the report varies them):

* ``patched``: A >= 0.75 and R <= 0.25, with at least two agreeing elements, and no removed pair left unless at
  least three added pairs are present; a fix that only removes lines is patched when R <= 0.25 and C >= 0.5;
* ``vulnerable``: R >= 0.75 and A <= 0.25, with at least two agreeing elements, and no added pair present unless
  at least three removed pairs are present; a fix that only adds lines is vulnerable when A <= 0.25 and
  C >= 0.5;
* ``absent``: none of the commit's files is in the released file;
* ``unclear``: anything else (partly present, refactored, or the code region does not exist yet).

When a unit has several fixing commits, commits whose signatures overlap (back-ports of one fix) are
alternatives and the most specific verdict among them is taken; commits that do not overlap (a fix in
several parts) must all agree, otherwise the version is ``partial``.
"""

from __future__ import annotations

HI, LO, CTX = 0.75, 0.25, 0.5


def counts(sig_files: list[dict], member_hashes: dict[str, set[str] | None]) -> dict:
    """member_hashes: repo path -> line hashes of the matched member (None when not matched)."""
    c = {"files": len(sig_files), "found": 0, "add": 0, "add_hit": 0, "rem": 0, "rem_hit": 0, "ctx": 0, "ctx_hit": 0}
    for f in sig_files:
        hs = member_hashes.get(f["path"])
        if hs is None:
            continue
        c["found"] += 1
        for key in ("add", "rem", "ctx"):
            c[key] += len(f[key])
            c[key + "_hit"] += sum(1 for x in f[key] if x in hs)
    return c


def label(c: dict, hi: float = HI, lo: float = LO, ctx_min: float = CTX) -> str:
    if c["found"] == 0:
        return "absent"
    a = c["add_hit"] / c["add"] if c["add"] else None
    r = c["rem_hit"] / c["rem"] if c["rem"] else None
    x = c["ctx_hit"] / c["ctx"] if c["ctx"] else 0.0
    if a is not None and r is not None:
        # elements agreeing with each verdict: present pairs of its side plus absent pairs of the other side
        ev_p = c["add_hit"] + (c["rem"] - c["rem_hit"])
        ev_v = c["rem_hit"] + (c["add"] - c["add_hit"])
        # a trace of the other side is tolerated only when the evidence for this side is broad
        if a >= hi and r <= lo and ev_p >= 2 and (c["rem_hit"] == 0 or c["add_hit"] >= 3):
            return "patched"
        if r >= hi and a <= lo and ev_v >= 2 and (c["add_hit"] == 0 or c["rem_hit"] >= 3):
            return "vulnerable"
        return "unclear"
    if a is not None:                       # the fix only adds lines
        if a >= hi:
            return "patched"
        if a <= lo and x >= ctx_min:
            return "vulnerable"
        return "unclear"
    if r is not None:                       # the fix only removes lines
        if r >= hi:
            return "vulnerable"
        if r <= lo and x >= ctx_min:
            return "patched"
        return "unclear"
    return "unclear"


def overlap(a: dict, b: dict) -> float:
    sa = {x for f in a["files"] for k in ("add", "rem") for x in f[k]}
    sb = {x for f in b["files"] for k in ("add", "rem") for x in f[k]}
    return len(sa & sb) / len(sa | sb) if sa | sb else 0.0


def groups(sigs: list[dict], threshold: float = 0.3) -> list[list[int]]:
    """Cluster a unit's commit signatures: overlapping ones are back-ports (alternatives) of the same fix."""
    out: list[list[int]] = []
    for i, s in enumerate(sigs):
        for g in out:
            if any(overlap(s, sigs[j]) >= threshold for j in g):
                g.append(i)
                break
        else:
            out.append([i])
    return out


_SPECIFIC = {"patched": 0, "vulnerable": 1, "unclear": 2, "absent": 3}


def combine(labels: list[str], grouping: list[list[int]]) -> str:
    """One label per version from the labels of every commit of a unit."""
    per_group = []
    for g in grouping:
        ls = [labels[i] for i in g]
        if "patched" in ls:
            per_group.append("patched")          # some back-port of the fix is in this file
        elif "vulnerable" in ls:
            per_group.append("vulnerable")
        else:
            per_group.append(min(ls, key=_SPECIFIC.get))
    decided = [x for x in per_group if x in ("patched", "vulnerable")]
    if not decided:
        return min(per_group, key=_SPECIFIC.get)
    if len(set(decided)) > 1:
        return "partial"
    if len(decided) < len(per_group):
        # one part is decided, another part could not be found or judged
        return decided[0] if all(x == "absent" for x in per_group if x not in decided) else "partial"
    return decided[0]
