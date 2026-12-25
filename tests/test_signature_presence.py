from patchpresence.presence import combine, counts, groups, label
from patchpresence.pypi import _tar_candidate, match_members
from patchpresence.signature import context_lines, file_hashes, file_signature, h, pair_key, shipped

PRE = """def render(value):
    text = str(value)
    return "<b>" + text + "</b>"

def other():
    return compute_something_else(1, 2)
"""
POST = """def render(value):
    text = escape(str(value))
    return "<b>" + text + "</b>"

def other():
    return compute_something_else(1, 2)
"""
DIFF = """diff --git a/pkg/render.py b/pkg/render.py
--- a/pkg/render.py
+++ b/pkg/render.py
@@ -1,3 +1,3 @@
 def render(value):
-    text = str(value)
+    text = escape(str(value))
     return "<b>" + text + "</b>"
"""


def test_shipped_filter():
    assert shipped("src/pkg/render.py")
    assert shipped("pkg/templates/admin/login.html")
    assert not shipped("tests/test_render.py")
    assert not shipped("pkg/tests/helpers.py")
    assert not shipped("docs/releases/4.2.txt")
    assert not shipped("CHANGES.rst")
    assert not shipped("setup.py")
    assert not shipped("pkg/test_render.py")


def test_signature_uses_line_pairs():
    sig = file_signature("pkg/render.py", PRE, POST, DIFF)
    assert sig["add"] == sorted([pair_key("def render(value):", "text = escape(str(value))"),
                                 pair_key("text = escape(str(value))", 'return "<b>" + text + "</b>"')])
    assert sig["rem"] == sorted([pair_key("def render(value):", "text = str(value)"),
                                 pair_key("text = str(value)", 'return "<b>" + text + "</b>"')])
    assert h('return "<b>" + text + "</b>"') in sig["ctx"]
    assert context_lines(DIFF) == ["def render(value):", 'return "<b>" + text + "</b>"']
    # white space does not matter: a re-indented copy of the fixed file still has the added pairs
    assert set(sig["add"]) <= file_hashes(POST.replace("    ", "\t"))


def test_a_line_that_already_exists_elsewhere_is_still_found_by_position():
    pre = "def a(x):\n    check(x)\n    run(x)\n\ndef b(alias):\n    store(alias)\n"
    post = "def a(x):\n    check(x)\n    run(x)\n\ndef b(alias):\n    check(x)\n    store(alias)\n"
    sig = file_signature("m.py", pre, post)
    assert pair_key("def b(alias):", "check(x)") in sig["add"]
    assert pair_key("def b(alias):", "store(alias)") in sig["rem"]
    assert label(counts([sig], {"m.py": file_hashes(pre)})) == "vulnerable"
    assert label(counts([sig], {"m.py": file_hashes(post)})) == "patched"


def test_labels():
    sig = file_signature("pkg/render.py", PRE, POST, DIFF)
    assert label(counts([sig], {"pkg/render.py": file_hashes(POST)})) == "patched"
    assert label(counts([sig], {"pkg/render.py": file_hashes(PRE)})) == "vulnerable"
    assert label(counts([sig], {"pkg/render.py": None})) == "absent"
    assert label(counts([sig], {"pkg/render.py": file_hashes("unrelated_function_body()\n")})) == "unclear"


def test_groups_and_combine():
    a = {"files": [{"add": ["1", "2"], "rem": ["3"]}]}
    b = {"files": [{"add": ["1", "2"], "rem": ["4"]}]}          # back-port of a
    c = {"files": [{"add": ["9"], "rem": ["8"]}]}               # second part of the fix
    g = groups([a, b, c])
    assert g == [[0, 1], [2]]
    assert combine(["patched", "vulnerable", "patched"], g) == "patched"
    assert combine(["vulnerable", "vulnerable", "patched"], g) == "partial"
    assert combine(["vulnerable", "unclear", "absent"], g) == "vulnerable"
    assert combine(["unclear", "unclear", "absent"], g) == "unclear"


def test_member_matching():
    members = ["pkg/__init__.py", "pkg/render.py", "pkg/vendor/render.py", "pkg-1.0.dist-info/RECORD"]
    assert match_members("src/pkg/render.py", members) == "pkg/render.py"
    assert match_members("lib/other/render.py", members) is None          # basename alone is ambiguous
    assert match_members("pkg/missing.py", members) is None
    assert _tar_candidate("src/pkg/render.py", "pkg-1.0/src/pkg/render.py")
    assert _tar_candidate("pkg/render.py", "pkg-1.0/pkg/render.py")
    assert not _tar_candidate("pkg/render.py", "pkg-1.0/tests/pkg/render.py")
