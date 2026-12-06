"""Deterministic target-origin and method policy, independent of model instructions."""

import re
from collections.abc import Iterable
from urllib.parse import urlsplit, urlunsplit

from ctf_harness.contracts.enums import BrowserAssetSource
from ctf_harness.contracts.labs import ExternalAssetRule, normalize_origin


class PolicyViolation(ValueError):
    """A denied attempt; the capture sink records its sanitized details."""


def safe_url(value: str) -> str:
    """Do not retain embedded credentials or control characters in denial diagnostics."""
    cleaned = re.sub(r"[\x00-\x20\x7f]", "?", value)
    try:
        parts = urlsplit(cleaned)
        authority = parts.netloc.rsplit("@", 1)[-1]
        return urlunsplit((parts.scheme, authority, parts.path, parts.query, ""))[:2048]
    except ValueError:
        return "<invalid-url>"


def scoped_url(value: str, method: str, target_origin: str) -> str:
    if method not in {"GET", "POST"}:
        raise PolicyViolation("method_not_allowed")
    if any(ord(char) <= 32 or ord(char) == 127 for char in value) or "\\" in value:
        raise PolicyViolation("invalid_url")
    try:
        origin = normalize_origin(value)
        parts = urlsplit(value)
        # Reject authorities parsed differently by browsers and HTTP stacks.
        if "%" in parts.netloc or parts.hostname is None or parts.hostname.endswith("."):
            raise ValueError("ambiguous authority")
    except (ValueError, UnicodeError):
        raise PolicyViolation("invalid_url") from None
    if origin != target_origin:
        raise PolicyViolation("origin_not_allowed")
    return urlunsplit(
        (parts.scheme.lower(), urlsplit(origin).netloc, parts.path or "/", parts.query, "")
    )


def scoped_asset_url(
    value: str,
    method: str,
    rules: Iterable[ExternalAssetRule],
    source: str,
) -> str:
    if method != "GET" or source not in {item.value for item in BrowserAssetSource}:
        raise PolicyViolation("asset_source_not_allowed")
    for rule in rules:
        if rule.source.value != source:
            continue
        try:
            return scoped_url(value, method, rule.origin)
        except PolicyViolation:
            continue
    raise PolicyViolation("asset_origin_not_allowed")
