"""Which versions an OSV record says are affected, for the PyPI ecosystem.

Follows the evaluation rules of the OSV schema: inside one range the events are sorted by version;
``introduced`` switches the state to affected, ``fixed`` switches it off at that version, and
``last_affected`` switches it off just after that version. A version is affected when any range, or the
record's explicit ``versions`` list, says so. Versions are compared with PEP 440 ordering.

The schema gives no order for an ``introduced`` and a ``fixed`` (or ``last_affected``) event at the same
version, and the answer for every later version depends on it. Such a range is treated as unreadable
(``None``) rather than resolved by a guess.
"""

from __future__ import annotations

from packaging.version import InvalidVersion, Version

_ORDER = {"introduced": 0, "fixed": 1, "last_affected": 2, "limit": 3}


def parse(v: str) -> Version | None:
    try:
        return Version(v)
    except (InvalidVersion, TypeError):
        return None


def _events(events: list[dict]) -> list[tuple] | None:
    out = []
    for e in events:
        if len(e) != 1:
            return None
        (kind, val), = e.items()
        if kind not in _ORDER:
            return None
        if kind == "introduced" and str(val) == "0":
            out.append((0, None, _ORDER[kind], kind))          # before every version
            continue
        v = parse(str(val))
        if v is None:
            return None
        out.append((1, v, _ORDER[kind], kind))
    starts = {v for first, v, _, kind in out if kind == "introduced" and first == 1}
    if any(kind in ("fixed", "last_affected") and v in starts for _, v, _, kind in out):
        return None
    out.sort(key=lambda t: (t[0], t[1] or Version("0"), t[2]))
    return out


def range_affects(events: list[dict], version: str) -> bool | None:
    """True/False for one ECOSYSTEM range; None when a version cannot be parsed."""
    v = parse(version)
    evs = _events(events)
    if v is None or evs is None:
        return None
    limits = [ev for _, ev, _, kind in evs if kind == "limit"]
    if limits and not any(v < lim for lim in limits):
        return False
    affected = False
    for first, ev, _, kind in evs:
        if kind == "introduced" and (first == 0 or v >= ev):
            affected = True
        elif kind == "fixed" and v >= ev:
            affected = False
        elif kind == "last_affected" and v > ev:
            affected = False
    return affected


def ranges_affect(ranges: list[dict], version: str) -> bool | None:
    """Evaluate every ECOSYSTEM range of one affected package; GIT ranges are ignored here."""
    results = [range_affects(r.get("events") or [], version) for r in ranges if r.get("type") == "ECOSYSTEM"]
    if not results:
        return None
    if any(r is True for r in results):
        return True
    if all(r is False for r in results):
        return False
    return None


def boundary_events(ranges: list[dict]) -> list[str]:
    """The versions at which an ECOSYSTEM range stops (fixed) or last applies (last_affected)."""
    out = []
    for r in ranges:
        if r.get("type") != "ECOSYSTEM":
            continue
        for e in r.get("events") or []:
            for kind in ("fixed", "last_affected"):
                if kind in e:
                    out.append(str(e[kind]))
    return out
