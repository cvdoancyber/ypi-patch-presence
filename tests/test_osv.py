from patchpresence.osv import boundary_events, range_affects, ranges_affect


def ev(*pairs):
    return [{k: v} for k, v in pairs]


def test_introduced_fixed():
    r = ev(("introduced", "0"), ("fixed", "2.0"))
    assert range_affects(r, "1.9") is True
    assert range_affects(r, "2.0rc1") is True        # PEP 440: a pre-release sorts before its release
    assert range_affects(r, "2.0") is False
    assert range_affects(r, "2.0.1") is False


def test_several_release_lines():
    r = ev(("introduced", "0"), ("fixed", "3.2.20"), ("introduced", "4.0"), ("fixed", "4.1.10"))
    assert range_affects(r, "3.2.19") is True
    assert range_affects(r, "3.2.20") is False
    assert range_affects(r, "3.2.25") is False
    assert range_affects(r, "4.0") is True
    assert range_affects(r, "4.1.10") is False


def test_last_affected_and_limit():
    assert range_affects(ev(("introduced", "1.0"), ("last_affected", "1.4")), "1.4") is True
    assert range_affects(ev(("introduced", "1.0"), ("last_affected", "1.4")), "1.4.1") is False
    assert range_affects(ev(("introduced", "1.0"), ("last_affected", "1.4")), "0.9") is False
    assert range_affects(ev(("introduced", "0"), ("limit", "2.0")), "2.1") is False


def test_events_out_of_order_and_bad_versions():
    assert range_affects(ev(("fixed", "2.0"), ("introduced", "1.0")), "1.5") is True
    assert range_affects(ev(("introduced", "0"), ("fixed", "not-a-version!")), "1.0") is None
    assert range_affects(ev(("introduced", "0")), "dev-branch") is None


def test_ranges_affect_and_boundaries():
    ranges = [{"type": "ECOSYSTEM", "events": ev(("introduced", "0"), ("fixed", "1.2"))},
              {"type": "GIT", "repo": "x", "events": ev(("introduced", "0"), ("fixed", "abc"))}]
    assert ranges_affect(ranges, "1.1") is True
    assert ranges_affect(ranges, "1.2") is False
    assert ranges_affect([], "1.0") is None
    assert boundary_events(ranges) == ["1.2"]


def test_tied_events_make_a_range_unreadable():
    # Merged records can carry "fixed 2.0.0" and "introduced 2.0.0" in one range; the schema gives no order.
    r = ev(("introduced", "0"), ("fixed", "2.0.0"), ("introduced", "2.0.0"), ("fixed", "2.11.2"))
    assert range_affects(r, "1.0") is None
    assert range_affects(r, "2.11.1") is None
    assert ranges_affect([{"type": "ECOSYSTEM", "events": r}], "2.11.1") is None
