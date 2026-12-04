"""Deterministic HTML outline hints for worker observation selection."""

from ctf_harness.evidence_outline import OUTLINE_ITEM_LIMIT, evidence_outline


def test_html_outline_extracts_offsets_for_login_structure() -> None:
    text = (
        "<html><head><title>Admin Login</title></head><body>"
        '<h1 class="title">Sign in</h1>'
        '<form action="/login.php" method="post">'
        '<input type="text" name="username" placeholder="Username">'
        '<input type="password" name="password">'
        '<button type="submit">Login</button>'
        "</form>"
        '<a href="/help">Help</a>'
        "</body></html>"
    )
    items, omitted = evidence_outline(text, "text/html; charset=UTF-8")
    assert omitted == 0
    assert [(item.kind, item.label) for item in items] == [
        ("title", "Admin Login"),
        ("heading", "Sign in"),
        ("form", "form action=/login.php method=post"),
        ("input", "input type=text name=username placeholder=Username"),
        ("input", "input type=password name=password"),
        ("link", "link href=/help"),
    ]
    for item in items:
        assert text[item.start : item.end]


def test_html_outline_uses_character_offsets_and_is_bounded() -> None:
    text = "<title>café</title>" + "".join(
        f'<a href="/{index}">link</a>' for index in range(OUTLINE_ITEM_LIMIT + 2)
    )
    items, omitted = evidence_outline(text, "text/html")
    assert items[0].label == "café"
    assert text[items[0].start : items[0].end] == "café"
    assert len(items) == OUTLINE_ITEM_LIMIT
    assert omitted == 3


def test_non_html_evidence_has_no_outline() -> None:
    assert evidence_outline('{"form":"not html"}', "application/json") == ((), 0)


def test_malformed_html_does_not_break_outline_extraction() -> None:
    text = "<title>Broken</title><form method='post'><input name='q'>"
    items, omitted = evidence_outline(text, "text/html")
    assert omitted == 0
    assert [item.kind for item in items] == ["title", "form", "input"]
    assert text[items[-1].start : items[-1].end] == "<input name='q'>"
