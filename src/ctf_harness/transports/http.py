"""Owned HTTP/1.1 streams with explicit redirect hops and synchronous socket abort."""

import asyncio
import hashlib
import ssl
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import partial
from urllib.parse import quote, urljoin, urlsplit

import h11

from ctf_harness.contracts.evidence import EvidenceMetadata, RequestAttempt
from ctf_harness.contracts.labs import ExternalAssetRule, normalize_origin
from ctf_harness.contracts.tasks import HTTPRequest, ToolResult
from ctf_harness.ports import EvidenceWrite, ToolCapturePort, ToolExecution
from ctf_harness.scope import PolicyViolation, scoped_asset_url, scoped_url
from ctf_harness.sessions import RunCookieJar, session_change_evidence


@dataclass(frozen=True)
class HTTPResponse:
    status: int
    headers: dict[str, str]
    set_cookie_headers: tuple[str, ...]
    body: bytes
    url: str
    truncated: bool


class ScopedHTTPTransport:
    requires_template_authorization = True

    def __init__(
        self,
        target_origin: str,
        *,
        stored_response_bytes: int = 1048576,
        tls_context: ssl.SSLContext | None = None,
        allowed_asset_rules: tuple[ExternalAssetRule, ...] = (),
    ) -> None:
        self.origin = normalize_origin(target_origin)
        self.limit = stored_response_bytes
        self.allowed_asset_rules = allowed_asset_rules
        if self.limit <= 0:
            raise ValueError("response limit must be positive")
        self.tls = tls_context or ssl.create_default_context()
        if self.tls.verify_mode != ssl.CERT_REQUIRED or not self.tls.check_hostname:
            raise ValueError("TLS verification is required")
        self._streams: set[asyncio.StreamWriter] = set()
        self._closed = False
        self._sequence = 0
        self._session_context_id: str | None = None
        self.cookies: RunCookieJar | None = None

    def bind_session(self, session_context_id: str) -> None:
        if self._closed:
            raise RuntimeError("transport_closed")
        if self._session_context_id is None:
            self._session_context_id = session_context_id
            self.cookies = RunCookieJar(session_context_id, self.origin)
        elif self._session_context_id != session_context_id:
            raise ValueError("session_context_mismatch")

    def abort(self) -> None:
        self._closed = True
        if self.cookies is not None:
            self.cookies.clear()
        for stream in tuple(self._streams):
            stream.transport.abort()

    async def close(self) -> None:
        self.abort()
        for stream in tuple(self._streams):
            await stream.wait_closed()

    async def execute(self, execution: ToolExecution, *, capture: ToolCapturePort) -> ToolResult:
        spec = execution.specification
        if not isinstance(spec, HTTPRequest):
            raise ValueError("HTTP transport requires HTTP specification")
        self.bind_session(execution.session_context_id)
        async with asyncio.timeout(execution.timeout_seconds):
            await self.request(
                execution,
                capture,
                spec.method,
                spec.url,
                spec.headers,
                spec.body.encode("utf-8") if spec.body is not None else b"",
            )
        return ToolResult(
            task_id=execution.task_id, invocation_id=execution.invocation_id, evidence_ids=()
        )

    async def request(
        self,
        execution: ToolExecution,
        capture: ToolCapturePort,
        method: str,
        url: str,
        headers: dict[str, str],
        body: bytes,
        *,
        source: str = "http",
    ) -> HTTPResponse:
        if self.cookies is None:
            raise RuntimeError("session_not_bound")
        while True:
            self._sequence += 1
            attempt = RequestAttempt(
                request_id=f"{execution.invocation_id}-request-{self._sequence}",
                task_id=execution.task_id,
                invocation_id=execution.invocation_id,
                started_at=datetime.now(UTC),
                method=method,
                url=url,
                source=source,
            )
            # Transport validation precedes opening a connection. The sink repeats policy checks
            # against the controller's immutable origin before reserving a dispatch unit.
            external_asset = False
            try:
                normalized = scoped_url(url, method, self.origin)
            except PolicyViolation as target_error:
                try:
                    normalized = scoped_asset_url(
                        url,
                        method,
                        self.allowed_asset_rules,
                        source,
                    )
                except PolicyViolation:
                    capture.deny_request(attempt, str(target_error))
                    raise target_error from None
                external_asset = True
            effective_headers = self._with_session_cookies(normalized, headers)
            authority = urlsplit(normalized).netloc
            if any(
                value.lower() != authority
                for key, value in effective_headers.items()
                if key.lower() == "host"
            ):
                capture.deny_request(attempt, "host_override")
            if self._closed:
                raise RuntimeError("transport_closed")
            response = await capture.dispatch_request(
                attempt,
                partial(
                    self._once,
                    execution,
                    capture,
                    attempt.request_id,
                    method,
                    normalized,
                    effective_headers,
                    body,
                    capture_response=not external_asset,
                ),
                headers=effective_headers,
                body=body,
            )
            before_version = self.cookies.snapshot().version
            self.cookies.update_from_set_cookie(normalized, response.set_cookie_headers)
            after_version = self.cookies.snapshot().version
            if after_version != before_version:
                capture.append_evidence(
                    session_change_evidence(
                        execution,
                        self.cookies,
                        f"{attempt.request_id}-session-context-{after_version}",
                    )
                )
            location = response.headers.get("location")
            if response.status not in {301, 302, 303, 307, 308} or location is None:
                return response
            url = urljoin(normalized, location)
            if response.status == 303 or (response.status in {301, 302} and method == "POST"):
                method, body = "GET", b""
                headers = {
                    key: value
                    for key, value in headers.items()
                    if key.lower() not in {"content-type", "content-length"}
                }

    def _with_session_cookies(self, url: str, headers: dict[str, str]) -> dict[str, str]:
        assert self.cookies is not None
        explicit = next(
            (value for key, value in headers.items() if key.lower() == "cookie"),
            None,
        )
        merged = {key: value for key, value in headers.items() if key.lower() != "cookie"}
        value = self.cookies.cookie_header(url, explicit)
        if value:
            merged["Cookie"] = value
        return merged

    async def _once(
        self,
        execution: ToolExecution,
        capture: ToolCapturePort,
        request_id: str,
        method: str,
        url: str,
        headers: dict[str, str],
        body: bytes,
        *,
        capture_response: bool,
    ) -> HTTPResponse:
        parts = urlsplit(url)
        reader, writer = await asyncio.open_connection(
            parts.hostname,
            parts.port or (443 if parts.scheme == "https" else 80),
            ssl=self.tls if parts.scheme == "https" else None,
            server_hostname=parts.hostname if parts.scheme == "https" else None,
        )
        self._streams.add(writer)
        if self._closed:
            writer.transport.abort()
            self._streams.discard(writer)
            raise RuntimeError("transport_closed")
        connection = h11.Connection(h11.CLIENT)
        retained = bytearray()
        response_headers: dict[str, str] = {}
        set_cookie_headers: list[str] = []
        status = 0
        truncated = False
        finished = False
        try:
            # Framing/authority are generated locally. No proxy, retry or redirect machinery.
            excluded = {
                "host",
                "content-length",
                "transfer-encoding",
                "connection",
                "accept-encoding",
            }
            outgoing = [
                (key.encode("ascii"), value.encode("latin-1"))
                for key, value in headers.items()
                if key.lower() not in excluded
            ]
            outgoing.extend(
                [
                    (b"Host", parts.netloc.encode("ascii")),
                    (b"Connection", b"close"),
                    (b"Accept-Encoding", b"identity"),
                    (b"Content-Length", str(len(body)).encode()),
                ]
            )
            target = quote(parts.path or "/", safe="/%:@!$&'()*+,;=-._~")
            if parts.query:
                target += "?" + quote(parts.query, safe="/%?:@!$&'()*+,;=-._~")
            wire = connection.send(
                h11.Request(method=method.encode(), target=target.encode(), headers=outgoing)
            )
            writer.write(wire or b"")
            if body:
                writer.write(connection.send(h11.Data(data=body)) or b"")
            writer.write(connection.send(h11.EndOfMessage()) or b"")
            await writer.drain()
            while not finished:
                event = connection.next_event()
                if event is h11.NEED_DATA:
                    data = await reader.read(65536)
                    connection.receive_data(data)
                elif isinstance(event, h11.Response):
                    status = event.status_code
                    response_headers = {
                        key.decode("ascii").lower(): value.decode("latin-1")
                        for key, value in event.headers
                    }
                    set_cookie_headers = [
                        value.decode("latin-1")
                        for key, value in event.headers
                        if key.lower() == b"set-cookie"
                    ]
                elif isinstance(event, h11.Data):
                    remaining = self.limit - len(retained)
                    retained.extend(event.data[:remaining])
                    if len(event.data) > remaining:
                        truncated = True
                        break
                elif isinstance(event, h11.EndOfMessage):
                    finished = True
                elif isinstance(event, h11.ConnectionClosed):
                    raise OSError("incomplete_response")
            return HTTPResponse(
                status,
                response_headers,
                tuple(set_cookie_headers),
                bytes(retained),
                url,
                truncated,
            )
        finally:
            writer.transport.abort()
            self._streams.discard(writer)
            try:
                await writer.wait_closed()
            except OSError:
                pass
            if status and capture_response:
                content = bytes(retained)
                media = response_headers.get("content-type", "application/octet-stream")
                charset = next(
                    (
                        part.split("=", 1)[1].strip(' "')
                        for part in media.split(";")[1:]
                        if part.strip().lower().startswith("charset=")
                    ),
                    None,
                )
                capture.append_evidence(
                    EvidenceWrite(
                        content=content,
                        metadata=EvidenceMetadata(
                            evidence_id=f"{request_id}-body",
                            captured_at=datetime.now(UTC),
                            task_id=execution.task_id,
                            invocation_id=execution.invocation_id,
                            content_hash=hashlib.sha256(content).hexdigest(),
                            artifact_location=f"sha256:{hashlib.sha256(content).hexdigest()}",
                            kind="response_body",
                            media_type=media,
                            encoding=charset,
                            stored_bytes=len(content),
                            truncated=truncated or not finished,
                        ),
                    )
                )
