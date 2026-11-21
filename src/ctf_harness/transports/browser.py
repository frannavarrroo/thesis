"""Playwright process relay: only parent-owned guarded HTTP streams contact targets."""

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
from ctf_harness.transports.http import ScopedHTTPTransport
from ctf_harness.transports.isolation import browser_command


class ScopedBrowserTransport:
    requires_template_authorization = True

    def __init__(self, http: ScopedHTTPTransport, *, action_limit: int = 10) -> None:
        self.http = http
        self.action_limit = action_limit
        self._process: asyncio.subprocess.Process | None = None
        self._closed = False
        self._handlers: set[asyncio.Task[None]] = set()

    def abort(self) -> None:
        self._closed = True
        self.http.abort()
        if self._process is not None:
            try:
                os.killpg(self._process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

    async def close(self) -> None:
        self.abort()
        if self._handlers:
            await asyncio.gather(*self._handlers, return_exceptions=True)
        if self._process is not None:
            await self._process.wait()
        await self.http.close()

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
        if self._closed or self._process is not None:
            raise RuntimeError("browser_unavailable")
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
            self.abort()
        assert process.stdin is not None and process.stdout is not None
        stdin = process.stdin
        config = {
            "origin": self.http.origin,
            "limit": self.http.limit,
            "timeout_ms": execution.timeout_seconds * 1000,
            "steps": [step.model_dump(mode="json") for step in spec.steps],
        }
        errors: list[BaseException] = []
        completed = False

        async def handle(message: dict[str, Any]) -> None:
            try:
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
                response = await self.http.request(
                    execution,
                    capture,
                    message["method"],
                    message["url"],
                    message["headers"],
                    base64.b64decode(message["body"], validate=True),
                    source=message["source"],
                )
                excluded = {"connection", "transfer-encoding", "content-length"}
                reply = {
                    "id": message["id"],
                    "status": response.status,
                    "headers": {
                        key: value for key, value in response.headers.items() if key not in excluded
                    },
                    "body": base64.b64encode(response.body).decode(),
                }
                stdin.write(json.dumps(reply).encode() + b"\n")
                await stdin.drain()
            except Exception as error:
                errors.append(error)
                self.abort()

        try:
            async with asyncio.timeout(execution.timeout_seconds):
                if await process.stdout.readline() != b"sc02-worker-ready\n":
                    raise RuntimeError("browser_isolation_unavailable")
                stdin.write(json.dumps(config).encode() + b"\n")
                await stdin.drain()
                while line := await process.stdout.readline():
                    message = json.loads(line)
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
                    elif message["kind"] == "done":
                        completed = True
                        break
                    elif message["kind"] == "error":
                        raise RuntimeError("browser_execution_failed")
                if self._handlers:
                    await asyncio.gather(*self._handlers, return_exceptions=True)
                if errors:
                    raise errors[0]
                if not completed:
                    raise RuntimeError("browser_worker_failed")
        finally:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            await process.wait()
            self._process = None
        return ToolResult(
            task_id=execution.task_id, invocation_id=execution.invocation_id, evidence_ids=()
        )
