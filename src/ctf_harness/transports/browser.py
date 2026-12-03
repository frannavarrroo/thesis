"""Persistent Playwright process relay; only parent HTTP streams contact targets."""

import asyncio
import base64
import hashlib
import json
import os
import signal
from datetime import UTC, datetime
from typing import Any

from ctf_harness.contracts.evidence import EvidenceMetadata, RequestAttempt
from ctf_harness.contracts.tasks import BrowserAction, ToolResult
from ctf_harness.ports import EvidenceWrite, ToolCapturePort, ToolExecution
from ctf_harness.scope import PolicyViolation, scoped_url
from ctf_harness.sessions import session_change_evidence
from ctf_harness.transports.http import ScopedHTTPTransport
from ctf_harness.transports.isolation import browser_command


class ScopedBrowserTransport:
    requires_template_authorization = True

    def __init__(self, http: ScopedHTTPTransport, *, action_limit: int = 10) -> None:
        self.http = http
        self.action_limit = action_limit
        self._process: asyncio.subprocess.Process | None = None
        self._closed = False
        self._busy = False
        self._worker_ready = False
        self._handlers: set[asyncio.Task[None]] = set()
        self._command_sequence = 0
        self._write_lock = asyncio.Lock()

    def abort(self) -> None:
        self._closed = True
        self.http.abort()
        if self._process is not None and self._process.returncode is None:
            try:
                os.killpg(self._process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

    async def _settle_handlers(self) -> None:
        if self._handlers:
            await asyncio.gather(*self._handlers, return_exceptions=True)

    @staticmethod
    def _close_transport(process: asyncio.subprocess.Process) -> None:
        transport = getattr(process, "_transport", None)
        if transport is not None:
            transport.close()

    async def _kill_process(self) -> None:
        process = self._process
        if process is None:
            return
        if process.returncode is None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        await process.wait()
        self._close_transport(process)
        self._process = None
        self._worker_ready = False

    async def close(self) -> None:
        if not self._closed and self._process is not None:
            stdin = self._process.stdin
            if stdin is not None:
                try:
                    await self._send({"kind": "shutdown"})
                    stdin.close()
                    await stdin.wait_closed()
                    await self._process.wait()
                    self._close_transport(self._process)
                except (BrokenPipeError, ConnectionError, OSError):
                    pass
                except asyncio.CancelledError:
                    await self._kill_process()
                    raise
        self._closed = True
        if self._process is not None and self._process.returncode is None:
            await self._kill_process()
        elif self._process is not None:
            self._close_transport(self._process)
            self._process = None
        self._worker_ready = False
        await self._settle_handlers()
        await self.http.close()

    async def _send(self, message: dict[str, Any]) -> None:
        process = self._process
        if process is None or process.stdin is None or process.returncode is not None:
            raise RuntimeError("browser_unavailable")
        async with self._write_lock:
            process.stdin.write(json.dumps(message).encode() + b"\n")
            await process.stdin.drain()

    @staticmethod
    async def _read(process: asyncio.subprocess.Process) -> dict[str, Any] | None:
        if process.stdout is None:
            raise RuntimeError("browser_unavailable")
        line = await process.stdout.readline()
        if not line:
            return None
        message = json.loads(line)
        if not isinstance(message, dict):
            raise RuntimeError("browser_protocol_error")
        return message

    async def _ensure_worker(self) -> None:
        if self._process is not None and self._process.returncode is None:
            if self._worker_ready:
                return
        process = await asyncio.create_subprocess_exec(
            *browser_command(),
            env={},
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
            start_new_session=True,
            limit=4 * self.http.limit + 65536,
        )
        self._process = process
        if self._closed:
            await self._kill_process()
            raise RuntimeError("browser_unavailable")
        if process.stdin is None or process.stdout is None:
            await self._kill_process()
            raise RuntimeError("browser_unavailable")
        marker = await process.stdout.readline()
        if marker != b"sc02-worker-ready\n":
            await self._kill_process()
            raise RuntimeError("browser_isolation_unavailable")
        await self._send({"origin": self.http.origin, "limit": self.http.limit})
        while True:
            message = await self._read(process)
            if message is None:
                await self._kill_process()
                raise RuntimeError("browser_worker_failed")
            if message.get("kind") == "ready":
                self._worker_ready = True
                return
            if message.get("kind") == "error":
                await self._kill_process()
                raise RuntimeError("browser_worker_failed")

    async def execute(self, execution: ToolExecution, *, capture: ToolCapturePort) -> ToolResult:
        spec = execution.specification
        if not isinstance(spec, BrowserAction) or len(spec.steps) > self.action_limit:
            raise ValueError("invalid browser sequence")
        for step in spec.steps:
            if step.operation == "navigate":
                url = step.value or self.http.origin
                try:
                    scoped_url(url, "GET", self.http.origin)
                except PolicyViolation as error:
                    capture.deny_request(
                        RequestAttempt(
                            request_id=f"{execution.invocation_id}-navigation-denied",
                            task_id=execution.task_id,
                            invocation_id=execution.invocation_id,
                            started_at=datetime.now(UTC),
                            method="GET",
                            url=url,
                            source="navigation",
                        ),
                        str(error),
                    )
        if self._closed or self._busy:
            raise RuntimeError("browser_unavailable")
        if self.http.cookies is None:
            raise RuntimeError("session_not_bound")
        self._busy = True
        errors: list[BaseException] = []
        completed = False

        async def handle(message: dict[str, Any]) -> None:
            try:
                cookies = self.http.cookies
                if cookies is None:
                    raise RuntimeError("session_not_bound")
                if message["kind"] == "denial":
                    capture.deny_request(
                        RequestAttempt(
                            request_id=f"{execution.invocation_id}-denied-{message['id']}",
                            task_id=execution.task_id,
                            invocation_id=execution.invocation_id,
                            started_at=datetime.now(UTC),
                            method=message["method"],
                            url=message["url"],
                            source=message["source"],
                        ),
                        message["reason"],
                    )
                    return
                response = await self.http.request(
                    execution,
                    capture,
                    message["method"],
                    message["url"],
                    message["headers"],
                    base64.b64decode(message["body"], validate=True),
                    source=message["source"],
                )
                excluded = {
                    "connection",
                    "content-length",
                    "set-cookie",
                    "transfer-encoding",
                }
                await self._send(
                    {
                        "kind": "response",
                        "id": message["id"],
                        "status": response.status,
                        "headers": {
                            key: value
                            for key, value in response.headers.items()
                            if key not in excluded
                        },
                        "body": base64.b64encode(response.body).decode(),
                        "cookies": cookies.browser_cookies(),
                    }
                )
            except PolicyViolation as error:
                errors.append(error)
                self.abort()
            except Exception as error:
                errors.append(error)
                self.abort()

        try:
            async with asyncio.timeout(execution.timeout_seconds):
                await self._ensure_worker()
                assert self.http.cookies is not None
                self._command_sequence += 1
                command_id = self._command_sequence
                await self._send(
                    {
                        "kind": "execute",
                        "id": command_id,
                        "timeout_ms": execution.timeout_seconds * 1000,
                        "steps": [step.model_dump(mode="json") for step in spec.steps],
                        "cookies": self.http.cookies.browser_cookies(),
                    }
                )
                process = self._process
                assert process is not None
                while True:
                    message = await self._read(process)
                    if message is None:
                        break
                    if message["kind"] in {"request", "denial"}:
                        task = asyncio.create_task(handle(message))
                        self._handlers.add(task)
                        task.add_done_callback(self._handlers.discard)
                    elif message["kind"] == "dom":
                        content = message["text"].encode("utf-8")[: self.http.limit]
                        digest = hashlib.sha256(content).hexdigest()
                        capture.append_evidence(
                            EvidenceWrite(
                                content=content,
                                metadata=EvidenceMetadata(
                                    evidence_id=f"{execution.invocation_id}-dom-{digest}",
                                    captured_at=datetime.now(UTC),
                                    task_id=execution.task_id,
                                    invocation_id=execution.invocation_id,
                                    content_hash=digest,
                                    artifact_location=f"sha256:{digest}",
                                    kind="dom_text",
                                    media_type="text/plain",
                                    encoding="utf-8",
                                    stored_bytes=len(content),
                                    truncated=len(content) >= self.http.limit,
                                ),
                            )
                        )
                    elif message["kind"] == "cookies":
                        before_version = self.http.cookies.snapshot().version
                        self.http.cookies.replace_from_browser(message["cookies"])
                        after_version = self.http.cookies.snapshot().version
                        if after_version != before_version:
                            capture.append_evidence(
                                session_change_evidence(
                                    execution,
                                    self.http.cookies,
                                    (
                                        f"{execution.invocation_id}-browser-session-context-"
                                        f"{after_version}"
                                    ),
                                )
                            )
                    elif message["kind"] == "done":
                        completed = True
                        break
                    elif message["kind"] == "error":
                        raise RuntimeError("browser_execution_failed")
                await self._settle_handlers()
                if errors:
                    raise errors[0]
                if not completed:
                    raise RuntimeError("browser_worker_failed")
        except BaseException:
            self.abort()
            raise
        finally:
            self._busy = False
            if self._closed:
                await self._kill_process()
                await self._settle_handlers()
        return ToolResult(
            task_id=execution.task_id,
            invocation_id=execution.invocation_id,
            evidence_ids=(),
        )
