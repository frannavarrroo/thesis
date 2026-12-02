"""Run-scoped runtime cookies shared by HTTP and browser transports."""

import time
from dataclasses import dataclass, field
from email.utils import parsedate_to_datetime
from http.cookies import SimpleCookie
from typing import Any, Literal
from urllib.parse import urlsplit

from ctf_harness.contracts.base import Identifier
from ctf_harness.contracts.labs import normalize_origin

SameSite = Literal["Strict", "Lax", "None"]


@dataclass(frozen=True)
class SessionCookie:
    name: str
    value: str = field(repr=False)
    domain: str
    path: str = "/"
    secure: bool = False
    http_only: bool = False
    expires: float | None = None
    same_site: SameSite | None = None


def _same_site(value: str) -> SameSite | None:
    normalized = value.strip().lower()
    values: dict[str, SameSite] = {
        "strict": "Strict",
        "lax": "Lax",
        "none": "None",
    }
    return values.get(normalized)


def _cookie_path(value: str) -> str:
    return value if value.startswith("/") else "/"


def _explicit_names(header: str | None) -> set[str]:
    names: set[str] = set()
    if header is None:
        return names
    for part in header.split(";"):
        name, separator, _ = part.partition("=")
        if separator and name.strip():
            names.add(name.strip())
    return names


class RunCookieJar:
    """Host-only cookie storage outside serialized state; values never reach prompts."""

    def __init__(self, session_context_id: Identifier, target_origin: str) -> None:
        self.session_context_id = session_context_id
        self.origin = normalize_origin(target_origin)
        self.host = urlsplit(self.origin).hostname or ""
        self._cookies: dict[tuple[str, str, str], SessionCookie] = {}
        self._closed = False

    def _ensure_open(self) -> None:
        if self._closed:
            raise RuntimeError("session_closed")

    @staticmethod
    def _key(cookie: SessionCookie) -> tuple[str, str, str]:
        return cookie.name, cookie.domain, cookie.path

    def _matching(self, url: str, now: float) -> list[SessionCookie]:
        parts = urlsplit(url)
        host = parts.hostname
        path = parts.path or "/"
        secure = parts.scheme == "https"
        matches: list[SessionCookie] = []
        for cookie in self._cookies.values():
            if cookie.expires is not None and cookie.expires <= now:
                continue
            if host != cookie.domain or (cookie.secure and not secure):
                continue
            boundary = cookie.path.rstrip("/")
            if not (cookie.path == "/" or path == cookie.path or path.startswith(boundary + "/")):
                continue
            matches.append(cookie)
        return sorted(matches, key=lambda item: (-len(item.path), item.name))

    def cookie_header(self, url: str, explicit: str | None = None) -> str:
        """Merge an explicit Cookie value with matching run cookies."""
        self._ensure_open()
        explicit_names = _explicit_names(explicit)
        runtime = [
            f"{cookie.name}={cookie.value}"
            for cookie in self._matching(url, time.time())
            if cookie.name not in explicit_names
        ]
        return "; ".join(part for part in ((explicit or "").strip(), *runtime) if part)

    def update_from_set_cookie(
        self, url: str, headers: tuple[str, ...], *, now: float | None = None
    ) -> None:
        self._ensure_open()
        timestamp = time.time() if now is None else now
        host = urlsplit(url).hostname
        if host != self.host:
            return
        for header in headers:
            parsed = SimpleCookie()
            try:
                parsed.load(header)
            except Exception:
                continue
            for name, morsel in parsed.items():
                domain = morsel["domain"].strip().lstrip(".").lower() or self.host
                if domain != self.host:
                    continue
                path = _cookie_path(morsel["path"])
                expires: float | None = None
                if morsel["max-age"]:
                    try:
                        max_age = int(morsel["max-age"])
                    except ValueError:
                        continue
                    expires = timestamp + max_age
                    if max_age <= 0:
                        self._cookies.pop((name, domain, path), None)
                        continue
                elif morsel["expires"]:
                    try:
                        expires = parsedate_to_datetime(morsel["expires"]).timestamp()
                    except (TypeError, ValueError, OverflowError):
                        continue
                    if expires <= timestamp:
                        self._cookies.pop((name, domain, path), None)
                        continue
                cookie = SessionCookie(
                    name=name,
                    value=morsel.value,
                    domain=domain,
                    path=path,
                    secure=bool(morsel["secure"]),
                    http_only=bool(morsel["httponly"]),
                    expires=expires,
                    same_site=_same_site(morsel["samesite"]),
                )
                self._cookies[self._key(cookie)] = cookie

    def browser_cookies(self, *, now: float | None = None) -> list[dict[str, Any]]:
        self._ensure_open()
        timestamp = time.time() if now is None else now
        result: list[dict[str, Any]] = []
        for cookie in sorted(
            self._cookies.values(),
            key=lambda item: (-len(item.path), item.name),
        ):
            if cookie.expires is not None and cookie.expires <= timestamp:
                continue
            item: dict[str, Any] = {
                "name": cookie.name,
                "value": cookie.value,
                "domain": cookie.domain,
                "path": cookie.path,
                "secure": cookie.secure,
                "httpOnly": cookie.http_only,
            }
            if cookie.expires is not None:
                item["expires"] = cookie.expires
            if cookie.same_site is not None:
                item["sameSite"] = cookie.same_site
            result.append(item)
        return result

    def replace_from_browser(
        self, cookies: list[dict[str, Any]], *, now: float | None = None
    ) -> None:
        self._ensure_open()
        timestamp = time.time() if now is None else now
        replacement: dict[tuple[str, str, str], SessionCookie] = {}
        for item in cookies:
            try:
                name = str(item["name"])
                value = str(item["value"])
                domain = str(item["domain"]).strip().lstrip(".").lower()
                path = _cookie_path(str(item.get("path", "/")))
            except (KeyError, TypeError, ValueError):
                continue
            if not name or domain != self.host:
                continue
            expires_value = item.get("expires")
            expires: float | None = None
            if isinstance(expires_value, int | float):
                if expires_value not in {-1, 0}:
                    expires = float(expires_value)
                    if expires <= timestamp:
                        continue
            elif isinstance(expires_value, str):
                try:
                    expires = float(expires_value)
                except ValueError:
                    continue
                if expires <= timestamp:
                    continue
            elif expires_value is not None:
                continue
            same_site_value = item.get("sameSite")
            cookie = SessionCookie(
                name=name,
                value=value,
                domain=domain,
                path=path,
                secure=bool(item.get("secure", False)),
                http_only=bool(item.get("httpOnly", False)),
                expires=expires,
                same_site=(
                    _same_site(str(same_site_value)) if same_site_value is not None else None
                ),
            )
            replacement[self._key(cookie)] = cookie
        self._cookies = replacement

    def clear(self) -> None:
        self._cookies.clear()
        self._closed = True
