import pytest

from ctf_harness.scope import PolicyViolation, safe_url, scoped_url


@pytest.mark.parametrize(
    ("url", "origin", "expected"),
    [
        (
            "HTTP://EXAMPLE.invalid:80/a?q=x#flag",
            "http://example.invalid",
            "http://example.invalid/a?q=x",
        ),
        ("https://example.invalid:443/", "https://example.invalid", "https://example.invalid/"),
        ("http://[::1]:8080/a", "http://[::1]:8080", "http://[::1]:8080/a"),
        (
            "http://bücher.invalid/x",
            "http://xn--bcher-kva.invalid",
            "http://xn--bcher-kva.invalid/x",
        ),
    ],
)
def test_normalized_scope(url: str, origin: str, expected: str) -> None:
    assert scoped_url(url, "GET", origin) == expected


@pytest.mark.parametrize(
    "url",
    [
        "https://example.invalid",
        "http://sub.example.invalid",
        "http://example.invalid:81",
        "http://user:PRIVATE@example.invalid",
        "http://example.invalid@other.invalid",
        "http://example.invalid./",
        "http://example.invalid\\@other.invalid",
        "http://example.invalid\n/",
        "http://%65xample.invalid",
        "http:///path",
        "file:///etc/passwd",
        "ftp://example.invalid",
        "ws://example.invalid",
        "http://host:bad",
    ],
)
def test_denied_urls(url: str) -> None:
    with pytest.raises(PolicyViolation):
        scoped_url(url, "GET", "http://example.invalid")


@pytest.mark.parametrize("method", ["DELETE", "PUT", "HEAD", "OPTIONS", "TRACE", "get", ""])
def test_denied_methods(method: str) -> None:
    with pytest.raises(PolicyViolation, match="method_not_allowed"):
        scoped_url("http://example.invalid", method, "http://example.invalid")


def test_denial_does_not_retain_credentials() -> None:
    assert "PRIVATE" not in safe_url("http://user:PRIVATE@other.invalid/a#secret")
