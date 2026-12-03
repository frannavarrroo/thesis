"""ST-07 runtime cookie jar behavior without network access."""

import pytest

from ctf_harness.sessions import RunCookieJar
from ctf_harness.transports.http import ScopedHTTPTransport


def test_set_cookie_path_secure_expiry_and_deletion() -> None:
    jar = RunCookieJar("session:test", "https://example.invalid")
    jar.update_from_set_cookie(
        "https://example.invalid/login",
        (
            "session=SECRET; Path=/; HttpOnly; SameSite=Lax",
            "admin=1; Path=/private; Secure",
            "foreign=1; Domain=other.invalid; Path=/",
        ),
        now=1000,
    )
    assert jar.cookie_header("https://example.invalid/") == "session=SECRET"
    assert jar.cookie_header("https://example.invalid/private") == ("admin=1; session=SECRET")
    assert jar.cookie_header("http://example.invalid/private") == "session=SECRET"

    jar.update_from_set_cookie(
        "https://example.invalid/",
        ("session=; Max-Age=0; Path=/",),
        now=1001,
    )
    assert jar.cookie_header("https://example.invalid/") == ""


def test_explicit_cookie_values_override_runtime_names() -> None:
    jar = RunCookieJar("session:test", "http://example.invalid")
    jar.update_from_set_cookie(
        "http://example.invalid/",
        ("a=runtime; Path=/", "c=three; Path=/"),
    )
    assert (
        jar.cookie_header("http://example.invalid/", "a=explicit; b=caller")
        == "a=explicit; b=caller; c=three"
    )


def test_browser_cookie_snapshot_round_trip_and_foreign_domain_rejection() -> None:
    jar = RunCookieJar("session:test", "http://example.invalid")
    jar.update_from_set_cookie(
        "http://example.invalid/login",
        (
            "session=BROWSER_SECRET; Path=/; HttpOnly; SameSite=Strict",
            "scoped=value; Path=/private",
        ),
    )
    snapshot = jar.browser_cookies()
    assert {item["name"] for item in snapshot} == {"session", "scoped"}
    replacement = RunCookieJar("session:test", "http://example.invalid")
    replacement.replace_from_browser(
        [
            *snapshot,
            {
                "name": "foreign",
                "value": "never",
                "domain": "other.invalid",
                "path": "/",
            },
            {
                "name": "session_cookie",
                "value": "session-value",
                "domain": "example.invalid",
                "path": "/",
                "expires": -1,
            },
        ]
    )
    assert replacement.cookie_header("http://example.invalid/private") == (
        "scoped=value; session=BROWSER_SECRET; session_cookie=session-value"
    )
    assert replacement.cookie_header("http://example.invalid/") == (
        "session=BROWSER_SECRET; session_cookie=session-value"
    )
    assert "never" not in replacement.cookie_header("http://example.invalid/")


def test_cookie_jar_clear_disables_further_access() -> None:
    jar = RunCookieJar("session:test", "http://example.invalid")
    jar.update_from_set_cookie("http://example.invalid/", ("session=SECRET; Path=/",))
    jar.clear()
    with pytest.raises(RuntimeError, match="session_closed"):
        jar.cookie_header("http://example.invalid/")
    with pytest.raises(RuntimeError, match="session_closed"):
        jar.update_from_set_cookie("http://example.invalid/", ("again=value; Path=/",))


def test_http_transport_rejects_session_context_changes() -> None:
    transport = ScopedHTTPTransport("http://example.invalid")
    transport.bind_session("session:one")
    transport.bind_session("session:one")
    with pytest.raises(ValueError, match="session_context_mismatch"):
        transport.bind_session("session:two")
    cookies = transport.cookies
    assert cookies is not None
    transport.abort()
    with pytest.raises(RuntimeError, match="session_closed"):
        cookies.cookie_header("http://example.invalid/")


def test_session_version_changes_only_for_material_cookie_updates() -> None:
    jar = RunCookieJar("session:test", "http://example.invalid")
    initial = jar.snapshot()
    assert initial.version == 0
    jar.update_from_set_cookie(
        "http://example.invalid/login",
        ("session=SECRET; Path=/",),
    )
    changed = jar.snapshot()
    assert changed.version == 1 and changed.digest != initial.digest
    assert jar.cookie_header("http://example.invalid/") == "session=SECRET"
    assert jar.snapshot() == changed
    jar.update_from_set_cookie(
        "http://example.invalid/login",
        ("session=SECRET; Path=/",),
    )
    assert jar.snapshot() == changed
