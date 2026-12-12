"""SC-01 acceptance uses real loopback HTTP/TLS servers and locked Chromium."""

import asyncio
import hashlib
import json
import sqlite3
import ssl
import stat
import subprocess
import sys
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path

import h11
import pytest

from ctf_harness.capture import CaptureCollector
from ctf_harness.config import inspect_configuration
from ctf_harness.contracts.enums import BrowserAssetSource
from ctf_harness.contracts.evidence import EvidenceReference
from ctf_harness.contracts.labs import ActionTemplate, ExternalAssetRule, RequestRule
from ctf_harness.contracts.run import RunInputs, RunState, initial_state
from ctf_harness.contracts.tasks import BrowserAction, BrowserStep, HTTPRequest
from ctf_harness.graph import GraphRunExecutor
from ctf_harness.ports import ModelResponse, RequestLimitError, ToolExecution
from ctf_harness.scope import PolicyViolation
from ctf_harness.supervisor import Supervisor
from ctf_harness.testing.capture import InMemoryEvidenceStore, ScriptedFlagMatcher
from ctf_harness.testing.scripted_model import ScriptedModel
from ctf_harness.transports.http import ScopedHTTPTransport
from ctf_harness.transports.tool import ScopedTool

pytestmark = [
    pytest.mark.integration,
    pytest.mark.enable_socket,
    pytest.mark.allow_hosts(["127.0.0.1", "::1"]),
]


def protected_snapshot(root: Path) -> tuple[tuple[str, str, int], ...]:
    return tuple(
        (
            path.name,
            hashlib.sha256(path.read_bytes()).hexdigest(),
            stat.S_IMODE(path.stat().st_mode),
        )
        for path in sorted(root.iterdir())
    )


def test_protected_snapshot_detects_mutation(tmp_path: Path) -> None:
    config = tmp_path / "service.toml"
    config.write_text("mode = 'read_only'")
    before = protected_snapshot(tmp_path)
    config.chmod(0o600)
    config.write_text("mode = 'changed'")
    assert protected_snapshot(tmp_path) != before


@dataclass
class Server:
    origin: str = ""
    requests: list[tuple[str, str, bytes]] = field(default_factory=list)
    request_headers: list[dict[str, str]] = field(default_factory=list)
    routes: dict[str, tuple[int, dict[str, str], bytes]] = field(default_factory=dict)
    dynamic: Callable[[str], tuple[int, dict[str, str], bytes]] | None = None
    active: set[asyncio.Task[None]] = field(default_factory=set)
    received: asyncio.Event = field(default_factory=asyncio.Event)


@asynccontextmanager
async def server(tls: ssl.SSLContext | None = None) -> AsyncIterator[Server]:
    fixture = Server()

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        current = asyncio.current_task()
        assert current is not None
        fixture.active.add(current)
        try:
            raw = await reader.readuntil(b"\r\n\r\n")
            lines = raw.decode("latin-1").split("\r\n")
            method, path, _ = lines[0].split(" ")
            headers = dict(line.split(": ", 1) for line in lines[1:] if ": " in line)
            body = await reader.readexactly(int(headers.get("Content-Length", "0")))
            fixture.requests.append((method, path, body))
            fixture.request_headers.append(headers)
            fixture.received.set()
            if path == "/stall":
                writer.write(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                    b"Content-Length: 1000\r\n\r\npartial"
                )
                await writer.drain()
                await reader.read()
                return
            status, reply_headers, content = fixture.routes.get(
                path, (200, {"content-type": "text/html"}, b"<body>OK</body>")
            )
            if fixture.dynamic is not None:
                status, reply_headers, content = fixture.dynamic(path)
            reply_headers = {
                **reply_headers,
                "content-length": str(len(content)),
                "connection": "close",
            }
            writer.write(f"HTTP/1.1 {status} Reply\r\n".encode())
            for key, value in reply_headers.items():
                writer.write(f"{key}: {value}\r\n".encode())
            writer.write(b"\r\n" + content)
            await writer.drain()
        except (OSError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass
            fixture.active.discard(current)

    listener = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=tls)
    port = listener.sockets[0].getsockname()[1]
    fixture.origin = f"{'https' if tls else 'http'}://127.0.0.1:{port}"
    try:
        yield fixture
    finally:
        listener.close()
        await listener.wait_closed()
        if fixture.active:
            await asyncio.gather(*fixture.active)


def run_state(deployment_file: Path, origin: str, max_iterations: int = 20) -> RunState:
    lab_path = deployment_file.parent.parent / "manifests/labs/example.json"
    lab = json.loads(lab_path.read_text())
    lab["target_origin"] = origin
    lab_path.write_text(json.dumps(lab))
    return initial_state(
        "sc01",
        RunInputs(
            target_url=origin,
            max_iterations=max_iterations,
            flag_regex="FLAG",
        ),
        inspect_configuration(deployment_file),
    )


async def perform(
    deployment_file: Path,
    origin: str,
    spec: HTTPRequest | BrowserAction,
    tls: ssl.SSLContext | None = None,
    allowed_asset_rules: tuple[ExternalAssetRule, ...] = (),
    template: ActionTemplate | None = None,
) -> CaptureCollector:
    state = run_state(deployment_file, origin).model_copy(update={"active_task_id": "task-1"})
    http = ScopedHTTPTransport(
        origin,
        tls_context=tls,
        allowed_asset_rules=allowed_asset_rules,
    )
    tool = ScopedTool(http)
    matcher = ScriptedFlagMatcher()
    supervisor = Supervisor(state.config.deployment.limits, tool, matcher)
    sink = CaptureCollector(state, "invocation-3", InMemoryEvidenceStore(), matcher, supervisor)
    if template is not None:
        sink.template = template
        sink.template_identity = (template.template_id, template.revision)
    try:
        try:
            await tool.execute(
                ToolExecution(
                    task_id="task-1",
                    invocation_id="invocation-3",
                    session_context_id="session:test",
                    specification=spec,
                    timeout_seconds=15.0,
                ),
                capture=sink,
            )
        except PolicyViolation:
            pass
        await sink.settle(state)
    finally:
        await tool.close()
        assert tool.browser._process is None
        assert not tool.browser._handlers
    return sink


def test_shared_session_cookie_jar_both_directions(deployment_file: Path) -> None:
    async def exercise() -> None:
        async with server() as allowed:
            allowed.routes["/login"] = (
                200,
                {
                    "content-type": "text/html",
                    "set-cookie": ("session=SESSION_SECRET; Path=/; HttpOnly; SameSite=Lax"),
                },
                b"<body>login complete</body>",
            )
            allowed.routes["/private"] = (
                200,
                {"content-type": "text/html"},
                b"<body>authenticated</body>",
            )
            state = run_state(deployment_file, allowed.origin).model_copy(
                update={"active_task_id": "task-1"}
            )
            http = ScopedHTTPTransport(allowed.origin)
            tool = ScopedTool(http)
            matcher = ScriptedFlagMatcher()
            supervisor = Supervisor(state.config.deployment.limits, tool, matcher)
            store = InMemoryEvidenceStore()

            async def execute(spec: HTTPRequest | BrowserAction, invocation: str) -> None:
                sink = CaptureCollector(state, invocation, store, matcher, supervisor)
                try:
                    await tool.execute(
                        ToolExecution(
                            task_id="task-1",
                            invocation_id=invocation,
                            session_context_id="session:st07",
                            specification=spec,
                            timeout_seconds=15.0,
                        ),
                        capture=sink,
                    )
                finally:
                    await sink.settle(state)

            await execute(
                BrowserAction(
                    kind="browser",
                    steps=(
                        BrowserStep(operation="navigate", value=allowed.origin + "/login"),
                        BrowserStep(operation="capture_text"),
                    ),
                ),
                "invocation-1",
            )
            process = tool.browser._process
            assert process is not None
            browser_pid = process.pid
            assert http.cookies is not None
            assert http.cookies.cookie_header(allowed.origin + "/private") == (
                "session=SESSION_SECRET"
            )
            await execute(
                HTTPRequest(
                    kind="http",
                    method="GET",
                    url=allowed.origin + "/private",
                    headers={},
                ),
                "invocation-2",
            )
            await execute(
                HTTPRequest(
                    kind="http",
                    method="GET",
                    url=allowed.origin + "/login",
                    headers={},
                ),
                "invocation-3",
            )
            await execute(
                BrowserAction(
                    kind="browser",
                    steps=(
                        BrowserStep(operation="navigate", value=allowed.origin + "/private"),
                        BrowserStep(operation="capture_text"),
                    ),
                ),
                "invocation-4",
            )
            assert tool.browser._process is not None
            assert tool.browser._process.pid == browser_pid

            private_headers = [
                headers
                for (_, path, _), headers in zip(
                    allowed.requests, allowed.request_headers, strict=True
                )
                if path == "/private"
            ]
            assert len(private_headers) == 2
            for headers in private_headers:
                assert any(
                    key.lower() == "cookie" and "session=SESSION_SECRET" in value
                    for key, value in headers.items()
                ), headers
            assert "SESSION_SECRET" not in state.model_dump_json()

            await tool.close()
            assert tool.browser._process is None
            assert not tool.browser._handlers
            assert not http._streams
            assert http.cookies is not None
            with pytest.raises(RuntimeError, match="session_closed"):
                http.cookies.cookie_header(allowed.origin)

    asyncio.run(exercise())


def test_reviewed_passive_assets_load_without_becoming_evidence(
    deployment_file: Path,
) -> None:
    async def exercise() -> None:
        async with server() as target, server() as assets:
            target.routes["/"] = (
                200,
                {"content-type": "text/html"},
                (
                    f'<body><link rel="stylesheet" href="{assets.origin}/style.css">'
                    f'<img src="{assets.origin}/logo.png"><p>Visible recon text</p></body>'
                ).encode(),
            )
            assets.routes["/style.css"] = (
                200,
                {"content-type": "text/css"},
                b"body { color: black; }",
            )
            assets.routes["/logo.png"] = (
                200,
                {"content-type": "image/png"},
                b"not-a-real-image",
            )
            rules = (
                ExternalAssetRule(origin=assets.origin, source=BrowserAssetSource.STYLESHEET),
                ExternalAssetRule(origin=assets.origin, source=BrowserAssetSource.IMAGE),
            )
            template = ActionTemplate(
                template_id="asset-recon",
                revision="1",
                description="Asset fixture",
                methods=("GET",),
                endpoint_paths=("/",),
                parameter_constraints={},
                browser_steps=(),
                expected_side_effects=("request_counters",),
                review_reference="asset fixture",
                enabled=True,
                request_rules=(RequestRule(method="GET", path="/"),),
                browser_sequence=(
                    BrowserStep(operation="navigate", value=target.origin),
                    BrowserStep(operation="capture_text"),
                ),
                external_assets=rules,
                allowed_vulnerability_classes=("reconnaissance",),
            )
            sink = await perform(
                deployment_file,
                target.origin,
                BrowserAction(kind="browser", steps=template.browser_sequence),
                allowed_asset_rules=rules,
                template=template,
            )
            assert not sink.denials
            assert [path for _, path, _ in target.requests] == ["/"]
            assert [path for _, path, _ in assets.requests] == ["/style.css", "/logo.png"]
            assert len(sink.requests) == 3
            external_request_ids = {
                request.request_id
                for request in sink.requests
                if request.url.startswith(assets.origin)
            }
            assert len(external_request_ids) == 2
            assert all(
                not any(
                    evidence.metadata.evidence_id.startswith(request_id)
                    for request_id in external_request_ids
                )
                for evidence in sink.evidence
            )

    asyncio.run(exercise())


def test_external_origin_is_not_allowed_for_scripts(deployment_file: Path) -> None:
    async def exercise() -> None:
        async with server() as target, server() as assets:
            target.routes["/"] = (
                200,
                {"content-type": "text/html"},
                f'<body><script src="{assets.origin}/app.js"></script></body>'.encode(),
            )
            rule = ExternalAssetRule(
                origin=assets.origin,
                source=BrowserAssetSource.STYLESHEET,
            )
            template = ActionTemplate(
                template_id="asset-recon",
                revision="1",
                description="Asset fixture",
                methods=("GET",),
                endpoint_paths=("/",),
                parameter_constraints={},
                browser_steps=(),
                expected_side_effects=("request_counters",),
                review_reference="asset fixture",
                enabled=True,
                request_rules=(RequestRule(method="GET", path="/"),),
                browser_sequence=(
                    BrowserStep(operation="navigate", value=target.origin),
                    BrowserStep(operation="capture_text"),
                ),
                external_assets=(rule,),
                allowed_vulnerability_classes=("reconnaissance",),
            )
            sink = await perform(
                deployment_file,
                target.origin,
                BrowserAction(kind="browser", steps=template.browser_sequence),
                allowed_asset_rules=(rule,),
                template=template,
            )
            assert not assets.requests
            assert sink.denials
            assert sink.denials[0].source == "script"
            assert sink.denials[0].reason == "origin_not_allowed"

    asyncio.run(exercise())


def test_external_asset_rule_does_not_authorize_http_worker(
    deployment_file: Path,
) -> None:
    async def exercise() -> None:
        async with server() as target, server() as assets:
            rule = ExternalAssetRule(
                origin=assets.origin,
                source=BrowserAssetSource.STYLESHEET,
            )
            template = ActionTemplate(
                template_id="asset-recon",
                revision="1",
                description="Asset fixture",
                methods=("GET",),
                endpoint_paths=("/",),
                parameter_constraints={},
                browser_steps=(),
                expected_side_effects=("request_counters",),
                review_reference="asset fixture",
                enabled=True,
                request_rules=(RequestRule(method="GET", path="/"),),
                external_assets=(rule,),
                allowed_vulnerability_classes=("reconnaissance",),
            )
            sink = await perform(
                deployment_file,
                target.origin,
                HTTPRequest(
                    kind="http",
                    method="GET",
                    url=assets.origin + "/style.css",
                    headers={},
                ),
                allowed_asset_rules=(rule,),
                template=template,
            )
            assert not assets.requests
            assert sink.denials
            assert sink.denials[0].source == "http"
            assert sink.denials[0].reason == "origin_not_allowed"

    asyncio.run(exercise())


def test_live_graph_session_cookie_is_absent_from_prompts_and_state(
    deployment_file: Path,
) -> None:
    async def exercise() -> None:
        async with server() as allowed:
            allowed.routes["/login"] = (
                200,
                {
                    "content-type": "text/html",
                    "set-cookie": ("session=SESSION_SECRET; Path=/; HttpOnly; SameSite=Lax"),
                },
                b"<body>login complete</body>",
            )
            allowed.routes["/private"] = (
                200,
                {"content-type": "text/html"},
                b"<body>authenticated</body>",
            )
            manifest_path = deployment_file.parent.parent / "manifests/labs/example.json"
            manifest = json.loads(manifest_path.read_text())
            definitions = {
                "browser-login": (
                    ("GET",),
                    ("/login",),
                    [{"operation": "navigate", "value": allowed.origin + "/login"}],
                    [{"operation": "capture_text"}],
                ),
                "http-private": (("GET",), ("/private",), [], []),
                "http-login": (("GET",), ("/login",), [], []),
                "browser-private": (
                    ("GET",),
                    ("/private",),
                    [{"operation": "navigate", "value": allowed.origin + "/private"}],
                    [{"operation": "capture_text"}],
                ),
            }
            templates: list[ActionTemplate] = []
            for template_id, (methods, paths, browser, capture) in definitions.items():
                template = ActionTemplate.model_validate(
                    {
                        "template_id": template_id,
                        "revision": "1",
                        "description": template_id,
                        "methods": methods,
                        "endpoint_paths": paths,
                        "parameter_constraints": {},
                        "browser_steps": [],
                        "expected_side_effects": ["authentication_cookies"],
                        "review_reference": "session fixture",
                        "enabled": True,
                        "browser_sequence": [*browser, *capture],
                        "request_rules": [{"method": "GET", "path": path} for path in paths],
                        "allowed_vulnerability_classes": ["reconnaissance"],
                    }
                )
                templates.append(template)
            manifest["action_templates"] = [
                template.model_dump(mode="json") for template in templates
            ]
            manifest["template_reviews"] = [
                {
                    "lab_id": manifest["lab_id"],
                    "lab_revision": manifest["revision"],
                    "template_id": template.template_id,
                    "template_revision": template.revision,
                    "review_reference": template.review_reference,
                    "template_sha256": template.review_digest(),
                    "incidental_effects": template.expected_side_effects,
                }
                for template in templates
            ]
            manifest_path.write_text(json.dumps(manifest))
            state = run_state(
                deployment_file,
                allowed.origin,
                max_iterations=24,
            )

            def response(value: object) -> ModelResponse:
                return ModelResponse(content=json.dumps(value), model_id="stub", usage={})

            actions = {
                "browser-login": {
                    "kind": "browser",
                    "steps": [
                        {"operation": "navigate", "value": allowed.origin + "/login"},
                        {"operation": "capture_text"},
                    ],
                },
                "http-private": {
                    "kind": "http",
                    "method": "GET",
                    "url": allowed.origin + "/private",
                    "headers": {},
                },
                "http-login": {
                    "kind": "http",
                    "method": "GET",
                    "url": allowed.origin + "/login",
                    "headers": {},
                },
                "browser-private": {
                    "kind": "browser",
                    "steps": [
                        {"operation": "navigate", "value": allowed.origin + "/private"},
                        {"operation": "capture_text"},
                    ],
                },
            }
            schedule = [
                ("BrowserWorker", "browser-login", None),
                ("HTTPWorker", "http-private", None),
                ("HTTPWorker", "http-login", None),
                ("BrowserWorker", "browser-private", None),
                (
                    "BrowserWorker",
                    "browser-login",
                    "invocation-3-request-1-session-context-1",
                ),
            ]
            planner = ScriptedModel(
                [
                    response(
                        {
                            "kind": "task",
                            "reasoning": f"Use the scheduled session fixture step {index}.",
                            "phase": "reconnaissance",
                            "transition_reason": "session fixture",
                            "objective": f"session step {index}",
                            "task": {
                                "worker": worker,
                                "vulnerability_class": "reconnaissance",
                                "template_id": template_id,
                                "template_revision": "1",
                                "inputs": {},
                                "evidence_dependencies": [],
                                **(
                                    {
                                        "retry_of": "task-1",
                                        "retry_reason": "session cookie changed",
                                        "retry_evidence": [retry_evidence],
                                    }
                                    if retry_evidence is not None
                                    else {}
                                ),
                            },
                        }
                    )
                    for index, (worker, template_id, retry_evidence) in enumerate(schedule, start=1)
                ]
                + [
                    response(
                        {
                            "kind": "task_exhausted",
                            "reasoning": "The session fixture schedule is complete.",
                            "reason": "done",
                        }
                    )
                ]
            )

            def worker_script(worker: str) -> ScriptedModel:
                responses: list[ModelResponse] = []
                for index, (assigned, template_id, _) in enumerate(schedule, start=1):
                    if assigned != worker:
                        continue
                    responses.extend(
                        [
                            response({"task_id": f"task-{index}", "tool": actions[template_id]}),
                            response(
                                {
                                    "task_id": f"task-{index}",
                                    "assessment": "inconclusive",
                                    "evidence_basis": "no_change",
                                    "evidence_ids": [],
                                    "explanation": "session fixture",
                                }
                            ),
                        ]
                    )
                return ScriptedModel(responses)

            http_worker = worker_script("HTTPWorker")
            browser_worker = worker_script("BrowserWorker")
            tool = ScopedTool(ScopedHTTPTransport(allowed.origin))
            store = InMemoryEvidenceStore()
            graph = GraphRunExecutor(
                planner=planner,
                http_worker=http_worker,
                browser_worker=browser_worker,
                tool=tool,
                evidence_store=store,
                flag_matcher=ScriptedFlagMatcher(),
                execution_mode="live",
            )
            finished = await graph.run(state)
            assert finished.termination_reason is not None
            assert finished.termination_reason.value == "task_exhausted"
            assert all(task.status.value == "completed" for task in finished.tasks)
            assert all(
                task.action_fingerprint is not None and task.context_fingerprint is not None
                for task in finished.tasks
            )
            assert [task.context_version for task in finished.tasks] == [1, 2, 2, 2, 2]
            assert finished.context_version == 2
            assert (
                finished.tasks[-1].action_identity_fingerprint
                == finished.tasks[0].action_identity_fingerprint
            )
            assert finished.tasks[-1].action_fingerprint != finished.tasks[0].action_fingerprint
            assert finished.tasks[-1].proposal.retry_of == "task-1"
            assert any(event.kind == "retry_accepted" for event in finished.execution_events)
            change_events = [
                event
                for event in finished.execution_events
                if event.kind == "session_context_change"
            ]
            assert change_events
            change_evidence = next(
                item for item in finished.evidence_index if item.kind == "network_event"
            )
            change_content = store.read(
                EvidenceReference(evidence_id=change_evidence.evidence_id)
            ).decode("utf-8")
            assert "SESSION_SECRET" not in change_content
            assert change_evidence.evidence_id in finished.context_evidence_ids
            private_headers = [
                headers
                for (_, path, _), headers in zip(
                    allowed.requests, allowed.request_headers, strict=True
                )
                if path == "/private"
            ]
            assert len(private_headers) == 2
            for headers in private_headers:
                assert any(
                    key.lower() == "cookie" and "session=SESSION_SECRET" in value
                    for key, value in headers.items()
                ), headers

            prompts = [
                message.content
                for model in (planner, http_worker, browser_worker)
                for request in model.calls
                for message in request.messages
            ]
            assert "SESSION_SECRET" not in finished.model_dump_json()
            assert all("SESSION_SECRET" not in prompt for prompt in prompts)
            assert tool.browser._process is None
            assert not tool.browser._handlers
            assert not tool.http._streams

    asyncio.run(exercise())


@pytest.mark.parametrize("method", ["GET", "POST"])
def test_http_redirects_checked_hop_by_hop(method: str, deployment_file: Path) -> None:
    async def exercise() -> None:
        async with server() as allowed, server() as denied:
            allowed.routes["/start"] = (302, {"location": "/next"}, b"")
            allowed.routes["/next"] = (307, {"location": denied.origin + "/never"}, b"")
            sink = await perform(
                deployment_file,
                allowed.origin,
                HTTPRequest(
                    kind="http",
                    method=method,
                    url=allowed.origin + "/start",
                    headers={},
                    body="test",
                ),
            )
            assert not denied.requests
            assert [path for _, path, _ in allowed.requests] == ["/start", "/next"]
            assert [verb for verb, _, _ in allowed.requests] == [method, "GET"]
            assert len(sink.requests) == 2 and sink.denials[0].reason == "origin_not_allowed"

    asyncio.run(exercise())


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_post_redirect_semantics(status: int, deployment_file: Path) -> None:
    async def exercise() -> None:
        async with server() as allowed:
            allowed.routes["/start"] = (status, {"location": "/end"}, b"")
            sink = await perform(
                deployment_file,
                allowed.origin,
                HTTPRequest(
                    kind="http",
                    method="POST",
                    url=allowed.origin + "/start",
                    headers={},
                    body="payload",
                ),
            )
            assert not sink.denials and len(sink.requests) == 2
            assert allowed.requests[-1] == (
                ("POST", "/end", b"payload") if status in {307, 308} else ("GET", "/end", b"")
            )

    asyncio.run(exercise())


def test_conflicting_host_never_reaches_server(deployment_file: Path) -> None:
    async def exercise() -> None:
        async with server() as allowed:
            sink = await perform(
                deployment_file,
                allowed.origin,
                HTTPRequest(
                    kind="http", method="GET", url=allowed.origin, headers={"Host": "other.invalid"}
                ),
            )
            assert not allowed.requests and not sink.requests
            assert sink.denials[0].reason == "host_override"

    asyncio.run(exercise())


@pytest.fixture
def tls_contexts(tmp_path: Path) -> tuple[ssl.SSLContext, ssl.SSLContext]:
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=127.0.0.1",
            "-addext",
            "subjectAltName=IP:127.0.0.1",
            "-keyout",
            str(key),
            "-out",
            str(cert),
        ],
        check=True,
        capture_output=True,
    )
    serving = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    serving.load_cert_chain(cert, key)
    trusting = ssl.create_default_context(cafile=str(cert))
    return serving, trusting


def test_https_verified_and_scheme_redirect_denied(
    tls_contexts: tuple[ssl.SSLContext, ssl.SSLContext],
    deployment_file: Path,
) -> None:
    async def exercise() -> None:
        async with server(tls_contexts[0]) as allowed, server() as denied:
            allowed.routes["/start"] = (302, {"location": denied.origin + "/never"}, b"")
            sink = await perform(
                deployment_file,
                allowed.origin,
                HTTPRequest(kind="http", method="GET", url=allowed.origin + "/start", headers={}),
                tls_contexts[1],
            )
            assert len(allowed.requests) == 1 and not denied.requests
            assert sink.denials

    asyncio.run(exercise())


def fixture_page(source: str, destination: str) -> str:
    if source == "navigation":
        return f'<a id="go" href="{destination}">go</a>'
    if source == "popup":
        return f'<button id="go" onclick="window.open(\'{destination}\')">go</button>'
    if source == "frame":
        return f'<iframe src="{destination}"></iframe>'
    if source == "script":
        return f'<script src="{destination}"></script>'
    if source == "style":
        return f'<link rel="stylesheet" href="{destination}">'
    if source == "image":
        return f'<img src="{destination}">'
    if source == "form":
        return f'<form action="{destination}" method="post"><button id="go">go</button></form>'
    if source == "xhr":
        return (
            f'<script>let x=new XMLHttpRequest(); x.open("GET","{destination}"); x.send();</script>'
        )
    return f'<script>fetch("{destination}").catch(()=>{{}});</script>'


@pytest.mark.parametrize(
    "source", ["navigation", "popup", "frame", "script", "style", "image", "form", "xhr", "fetch"]
)
@pytest.mark.parametrize("out_of_scope", [False, True])
def test_browser_request_sources(source: str, out_of_scope: bool, deployment_file: Path) -> None:
    async def exercise() -> None:
        async with server() as allowed, server() as denied:
            destination = (denied.origin if out_of_scope else allowed.origin) + "/resource"
            allowed.routes["/"] = (
                200,
                {"content-type": "text/html"},
                ("<body>" + fixture_page(source, destination) + "</body>").encode(),
            )
            steps = [BrowserStep(operation="navigate", value=allowed.origin)]
            if source in {"navigation", "popup", "form"}:
                steps.append(BrowserStep(operation="click", selector="#go"))
            steps.append(BrowserStep(operation="capture_text"))
            sink = await perform(
                deployment_file, allowed.origin, BrowserAction(kind="browser", steps=tuple(steps))
            )
            assert not denied.requests
            if out_of_scope:
                assert sink.denials and sink.denials[0].reason == "origin_not_allowed"
                assert not any(path == "/resource" for _, path, _ in allowed.requests)
            else:
                assert not sink.denials
                assert any(path == "/resource" for _, path, _ in allowed.requests)
            before = len(allowed.requests)
            await asyncio.sleep(0.02)
            assert len(allowed.requests) == before

    asyncio.run(exercise())


@pytest.mark.parametrize(
    "feature",
    ["websocket", "websocket_same", "service_worker", "download", "scheme", "method", "attachment"],
)
def test_browser_prohibited_features(feature: str, deployment_file: Path) -> None:
    async def exercise() -> None:
        async with server() as allowed, server() as denied:
            target = denied.origin + "/never"
            if feature == "websocket_same":
                target = allowed.origin + "/never"
            if feature in {"websocket", "websocket_same"}:
                page = f'<script>new WebSocket("{target.replace("http:", "ws:")}");</script>'
            elif feature == "service_worker":
                page = '<script>navigator.serviceWorker.register("/sw.js").catch(()=>{});</script>'
            elif feature == "download":
                page = f'<a id="go" download href="{target}">download</a>'
            elif feature == "method":
                page = '<script>fetch("/never", {method:"DELETE"}).catch(()=>{});</script>'
            elif feature == "attachment":
                page = '<a id="go" href="/attachment">download</a>'
                allowed.routes["/attachment"] = (
                    200,
                    {"content-disposition": 'attachment; filename="x.txt"'},
                    b"file bytes",
                )
            else:
                page = '<a id="go" href="ftp://127.0.0.1/never">ftp</a>'
            allowed.routes["/"] = (
                200,
                {"content-type": "text/html"},
                ("<body>" + page + "</body>").encode(),
            )
            steps = [BrowserStep(operation="navigate", value=allowed.origin)]
            if feature in {"download", "scheme", "attachment"}:
                steps.append(BrowserStep(operation="click", selector="#go"))
            sink = await perform(
                deployment_file, allowed.origin, BrowserAction(kind="browser", steps=tuple(steps))
            )
            assert not denied.requests
            assert sink.denials
            assert not any(path in {"/sw.js", "/never"} for _, path, _ in allowed.requests)
            assert len(sink.requests) == len(allowed.requests)

    asyncio.run(exercise())


def test_browser_allows_reviewed_font_with_attachment_header(
    deployment_file: Path,
) -> None:
    async def exercise() -> None:
        async with server() as allowed:
            allowed.routes["/"] = (
                200,
                {"content-type": "text/html"},
                (
                    b"<style>@font-face{font-family:reviewed;"
                    b'src:url("/font.woff2") format("woff2")}'
                    b"body{font-family:reviewed}</style><body>font</body>"
                ),
            )
            allowed.routes["/font.woff2"] = (
                200,
                {
                    "content-type": "font/woff2",
                    "content-disposition": 'attachment; filename="font.woff2"',
                },
                b"font bytes",
            )
            template = ActionTemplate.model_validate(
                {
                    "template_id": "font-fixture",
                    "revision": "1",
                    "description": "reviewed font fixture",
                    "methods": ["GET"],
                    "endpoint_paths": ["/", "/font.woff2"],
                    "parameter_constraints": {},
                    "browser_steps": [],
                    "expected_side_effects": ["request_counters"],
                    "review_reference": "font fixture",
                    "enabled": True,
                    "request_rules": [
                        {"method": "GET", "path": "/"},
                        {"method": "GET", "path": "/font.woff2"},
                    ],
                    "browser_sequence": [
                        {"operation": "navigate", "value": allowed.origin},
                        {"operation": "capture_text"},
                    ],
                    "allowed_vulnerability_classes": ["reconnaissance"],
                }
            )
            sink = await perform(
                deployment_file,
                allowed.origin,
                BrowserAction(
                    kind="browser",
                    steps=(
                        BrowserStep(operation="navigate", value=allowed.origin),
                        BrowserStep(operation="capture_text"),
                    ),
                ),
                template=template,
            )
            assert not sink.denials
            assert any(path == "/font.woff2" for _, path, _ in allowed.requests)

    asyncio.run(exercise())


def test_browser_redirect_hops_use_the_relay(deployment_file: Path) -> None:
    async def exercise() -> None:
        async with server() as allowed, server() as denied:
            allowed.routes["/start"] = (302, {"location": "/middle"}, b"")
            allowed.routes["/middle"] = (307, {"location": denied.origin + "/never"}, b"")
            sink = await perform(
                deployment_file,
                allowed.origin,
                BrowserAction(
                    kind="browser",
                    steps=(BrowserStep(operation="navigate", value=allowed.origin + "/start"),),
                ),
            )
            assert not denied.requests and len(sink.requests) == 2
            assert [path for _, path, _ in allowed.requests] == ["/start", "/middle"]
            assert sink.denials[0].reason == "origin_not_allowed"

    asyncio.run(exercise())


@pytest.mark.parametrize(
    "case",
    [
        "origin",
        "missing",
        "disabled",
        "revision",
        "value",
        "method",
        "write",
        "allowed",
        "read_post",
        "redirect",
        "browser",
        "browser_subrequest",
        "browser_step",
    ],
)
def test_live_graph_template_authorization(deployment_file: Path, case: str) -> None:
    async def exercise() -> None:
        async with server() as allowed, server() as denied:
            browser = case.startswith("browser")
            lab_path = deployment_file.parent.parent / "manifests/labs/example.json"
            manifest = json.loads(lab_path.read_text())
            steps = [{"operation": "navigate", "value": allowed.origin + "/"}]
            manifest["action_templates"] = (
                []
                if case == "missing"
                else [
                    {
                        "template_id": "test",
                        "revision": "1",
                        "description": "Read fixture",
                        "methods": ["GET"],
                        "endpoint_paths": ["/"],
                        "parameter_constraints": {},
                        "browser_steps": [],
                        "expected_side_effects": [],
                        "review_reference": "synthetic fixture",
                        "enabled": case != "disabled",
                        "browser_sequence": steps if browser else [],
                        "allowed_vulnerability_classes": ["reconnaissance"],
                        "request_rules": [
                            {"method": "GET", "path": "/", "query": {"view": ["summary"]}}
                            if not browser
                            else {"method": "GET", "path": "/"}
                        ],
                    }
                ]
            )
            if case == "read_post":
                template = manifest["action_templates"][0]
                template["methods"] = ["POST"]
                template["request_rules"] = [
                    {"method": "POST", "path": "/", "form": {"view": ["summary"]}}
                ]
            for item in manifest["action_templates"]:
                item["expected_side_effects"] = ["request_counters"]
            manifest["template_reviews"] = [
                {
                    "lab_id": manifest["lab_id"],
                    "lab_revision": manifest["revision"],
                    "template_id": item["template_id"],
                    "template_revision": item["revision"],
                    "review_reference": item["review_reference"],
                    "template_sha256": ActionTemplate.model_validate(item).review_digest(),
                    "incidental_effects": item["expected_side_effects"],
                }
                for item in manifest["action_templates"]
                if item["enabled"]
            ]
            lab_path.write_text(json.dumps(manifest))
            fixture = deployment_file.parent / "read_only_fixture"
            fixture.mkdir()
            database = fixture / "business.sqlite"
            app = fixture / "app.txt"
            config = fixture / "service.toml"
            app.write_text("fixture application")
            config.write_text("mode = 'read_only'\n")
            with sqlite3.connect(database) as connection:
                connection.execute("CREATE TABLE business (name TEXT)")
                connection.execute("INSERT INTO business VALUES (?)", ("sample",))

            def respond(path: str) -> tuple[int, dict[str, str], bytes]:
                with sqlite3.connect(database) as connection:
                    if path == "/delete":
                        connection.execute("DELETE FROM business")
                    data = connection.execute("SELECT name FROM business").fetchone()
                return 200, {"content-type": "text/plain"}, str(data).encode()

            if case in {"allowed", "read_post", "write"}:
                allowed.dynamic = respond
            before = protected_snapshot(fixture)
            if case == "redirect":
                allowed.routes["/?view=summary"] = (302, {"location": "/unlisted"}, b"")
            if case == "browser_subrequest":
                allowed.routes["/"] = (200, {"content-type": "text/html"}, b'<img src="/unlisted">')
            state = run_state(deployment_file, allowed.origin)
            proposal = {
                "kind": "task",
                "reasoning": "Use the scope fixture to test the selected policy case.",
                "phase": "reconnaissance",
                "transition_reason": "test",
                "objective": "scope check",
                "task": {
                    "worker": "BrowserWorker" if browser else "HTTPWorker",
                    "vulnerability_class": "reconnaissance",
                    "template_id": "test",
                    "template_revision": "2" if case == "revision" else "1",
                    "inputs": {},
                    "evidence_dependencies": [],
                },
            }
            prepared = {
                "task_id": "task-1",
                "tool": {
                    "kind": "http",
                    "method": "POST" if case in {"method", "write"} else "GET",
                    "url": (
                        denied.origin + "/never"
                        if case == "origin"
                        else allowed.origin
                        + (
                            "/delete"
                            if case == "write"
                            else "/?view=other"
                            if case == "value"
                            else "/?view=summary"
                        )
                    ),
                    "headers": {},
                },
            }

            if case == "read_post":
                prepared["tool"] = {
                    "kind": "http",
                    "method": "POST",
                    "url": allowed.origin + "/",
                    "headers": {"Content-Type": "application/x-www-form-urlencoded"},
                    "body": "view=summary",
                }
            if browser:
                prepared["tool"] = {
                    "kind": "browser",
                    "steps": steps if case != "browser_step" else [{"operation": "capture_text"}],
                }

            def reply(value: object) -> ModelResponse:
                return ModelResponse(content=json.dumps(value), model_id="stub", usage={})

            planner = ScriptedModel(
                [
                    reply(proposal),
                    reply(
                        {
                            "kind": "task_exhausted",
                            "reasoning": "The scope fixture case is complete.",
                            "reason": "done",
                        }
                    ),
                ]
            )
            worker = ScriptedModel(
                [
                    reply(prepared),
                    reply(
                        {
                            "task_id": "task-1",
                            "assessment": "inconclusive",
                            "evidence_basis": "no_change",
                            "evidence_ids": [],
                            "explanation": "Fixture checked",
                        }
                    ),
                ]
            )
            graph = GraphRunExecutor(
                planner=planner,
                http_worker=ScriptedModel([]) if browser else worker,
                browser_worker=worker if browser else ScriptedModel([]),
                tool=ScopedTool(ScopedHTTPTransport(allowed.origin)),
                evidence_store=InMemoryEvidenceStore(),
                flag_matcher=ScriptedFlagMatcher(),
                execution_mode="live",
            )
            outcome = await graph.execute(state)
            assert outcome.execution_mode == "live"
            assert not denied.requests
            assert protected_snapshot(fixture) == before
            if case in {"allowed", "browser", "read_post"}:
                assert outcome.termination_reason.value == "task_exhausted"
                assert outcome.requests_started == len(allowed.requests) >= 1
                assert not outcome.policy_denials
            elif case in {"missing", "disabled", "revision"}:
                assert outcome.termination_reason.value == "invalid_output"
                assert outcome.requests_started == len(allowed.requests) == 0
                assert not outcome.policy_denials
                assert not worker.calls
            else:
                assert outcome.termination_reason.value == "policy_violation"
                assert outcome.requests_started == len(allowed.requests)
                assert len(allowed.requests) == int(case in {"redirect", "browser_subrequest"})
                assert len(outcome.evidence_index) == len(allowed.requests)
                denial = outcome.policy_denials[0]
                assert denial.details["template_id"] == "test"
                assert denial.details["reason"] == {
                    "origin": "origin_not_allowed",
                    "browser_step": "template_browser_denied",
                }.get(case, "template_request_denied")
                assert len(worker.calls) == 1

    asyncio.run(exercise())


def test_live_request_budget_rejects_extra_redirect(deployment_file: Path) -> None:
    async def exercise() -> None:
        async with server() as allowed:
            allowed.routes["/"] = (302, {"location": "/again"}, b"")
            data = run_state(deployment_file, allowed.origin).model_dump()
            data["config"]["deployment"]["limits"]["target_requests_per_run"] = 1
            # The standalone transport fixture supplies a synthetic capture owner.
            state = RunState.model_validate(data).model_copy(update={"active_task_id": "task-1"})
            tool = ScopedTool(ScopedHTTPTransport(allowed.origin))
            matcher = ScriptedFlagMatcher()
            supervisor = Supervisor(state.config.deployment.limits, tool, matcher)
            sink = CaptureCollector(
                state, "invocation-3", InMemoryEvidenceStore(), matcher, supervisor
            )
            try:
                with pytest.raises(RequestLimitError):
                    await tool.execute(
                        ToolExecution(
                            task_id="task-1",
                            invocation_id="invocation-3",
                            session_context_id="session:test",
                            specification=HTTPRequest(
                                kind="http", method="GET", url=allowed.origin, headers={}
                            ),
                            timeout_seconds=5.0,
                        ),
                        capture=sink,
                    )
                assert len(allowed.requests) == len(sink.requests) == 1
            finally:
                await tool.close()

    asyncio.run(exercise())


def test_http_abort_retains_partial_response_and_closes_stream(
    deployment_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def exercise() -> None:
        async with server() as allowed:
            state = run_state(deployment_file, allowed.origin).model_copy(
                update={"active_task_id": "task-1"}
            )
            tool = ScopedTool(ScopedHTTPTransport(allowed.origin))
            matcher = ScriptedFlagMatcher()
            supervisor = Supervisor(state.config.deployment.limits, tool, matcher)
            sink = CaptureCollector(
                state, "invocation-3", InMemoryEvidenceStore(), matcher, supervisor
            )
            operation = asyncio.create_task(
                tool.execute(
                    ToolExecution(
                        task_id="task-1",
                        invocation_id="invocation-3",
                        session_context_id="session:test",
                        timeout_seconds=5.0,
                        specification=HTTPRequest(
                            kind="http", method="GET", url=allowed.origin + "/stall", headers={}
                        ),
                    ),
                    capture=sink,
                )
            )
            received = asyncio.Event()
            original_next = h11.Connection.next_event

            def next_event(connection: h11.Connection) -> object:
                event = original_next(connection)
                if isinstance(event, h11.Data):
                    received.set()
                return event

            monkeypatch.setattr(h11.Connection, "next_event", next_event)
            try:
                await asyncio.wait_for(received.wait(), timeout=2)
                supervisor.abort()
                await asyncio.wait_for(asyncio.gather(operation, return_exceptions=True), timeout=2)
                assert len(sink.requests) == len(allowed.requests) == 1
                assert not tool.http._streams
                assert sink.evidence and sink.evidence[0].metadata.truncated
            finally:
                if not operation.done():
                    operation.cancel()
                await tool.close()

    asyncio.run(exercise())


def test_browser_abort_reaps_worker_during_active_relay(deployment_file: Path) -> None:
    async def exercise() -> None:
        async with server() as allowed:
            state = run_state(deployment_file, allowed.origin).model_copy(
                update={"active_task_id": "task-1"}
            )
            tool = ScopedTool(ScopedHTTPTransport(allowed.origin))
            matcher = ScriptedFlagMatcher()
            supervisor = Supervisor(state.config.deployment.limits, tool, matcher)
            sink = CaptureCollector(
                state, "invocation-3", InMemoryEvidenceStore(), matcher, supervisor
            )
            operation = asyncio.create_task(
                tool.execute(
                    ToolExecution(
                        task_id="task-1",
                        invocation_id="invocation-3",
                        session_context_id="session:test",
                        timeout_seconds=15.0,
                        specification=BrowserAction(
                            kind="browser",
                            steps=(
                                BrowserStep(operation="navigate", value=allowed.origin + "/stall"),
                            ),
                        ),
                    ),
                    capture=sink,
                )
            )
            try:
                await asyncio.wait_for(allowed.received.wait(), timeout=10)
                process = tool.browser._process
                assert process is not None
                supervisor.abort()
                await asyncio.wait_for(asyncio.gather(operation, return_exceptions=True), timeout=2)
                assert process.returncode is not None
                assert tool.browser._process is None
                assert not tool.http._streams and not tool.browser._handlers
                assert len(sink.requests) == len(allowed.requests) == 1
            finally:
                if not operation.done():
                    operation.cancel()
                await tool.close()

    asyncio.run(exercise())


def test_killed_request_is_not_replayed(deployment_file: Path) -> None:
    script = """
import json
import os
import sys
from ctf_harness.cli import main
from ctf_harness.graph import GraphRunExecutor
from ctf_harness.ports import ModelResponse
from ctf_harness.testing.scripted_model import ScriptedModel
from ctf_harness.transports.http import ScopedHTTPTransport
from ctf_harness.transports.tool import ScopedTool

origin, deployment, action = sys.argv[1:]
os.environ["CTF_HARNESS_CONFIG"] = deployment
def response(data):
    return ModelResponse(content=json.dumps(data), model_id="fixture", usage={})

if action == "request":
    plans = [response({
        "kind": "task", "reasoning": "Read the stalled fixture request.",
        "phase": "reconnaissance", "transition_reason": "fixture",
        "objective": "read fixture", "task": {
            "worker": "HTTPWorker", "vulnerability_class": "reconnaissance",
            "template_id": "read", "template_revision": "1", "inputs": {},
            "evidence_dependencies": [],
        },
    })]
    preparation = [response({
        "task_id": "task-1",
        "tool": {"kind": "http", "method": "GET", "url": origin + "/stall", "headers": {}},
    })]
else:
    plans = [response({
        "kind": "task_exhausted",
        "reasoning": "Start with no inherited work from the interrupted process.",
        "reason": "fresh fixture run",
    })]
    preparation = []
graph = GraphRunExecutor(
    planner=ScriptedModel(plans), http_worker=ScriptedModel(preparation),
    browser_worker=ScriptedModel([]), tool=ScopedTool(ScopedHTTPTransport(origin)),
    execution_mode="live",
)
class RecordRunID:
    async def execute(self, state, *, event_sink=None):
        print(state.run_id, file=sys.stderr, flush=True)
        return await graph.execute(state, event_sink=event_sink)
raise SystemExit(main([
    "run", "--target-url", origin, "--max-iterations", "20", "--flag-regex", "FLAG",
], executor=RecordRunID()))
"""

    async def exercise() -> None:
        async with server() as fixture:
            path = deployment_file.parent.parent / "manifests/labs/example.json"
            manifest = json.loads(path.read_text())
            template = ActionTemplate.model_validate(
                {
                    "template_id": "read",
                    "revision": "1",
                    "description": "Read fixture",
                    "methods": ["GET"],
                    "endpoint_paths": ["/stall"],
                    "parameter_constraints": {},
                    "browser_steps": [],
                    "expected_side_effects": ["request_counters"],
                    "review_reference": "fixture review",
                    "enabled": True,
                    "request_rules": [{"method": "GET", "path": "/stall"}],
                    "allowed_vulnerability_classes": ["reconnaissance"],
                }
            )
            manifest["action_templates"] = [template.model_dump(mode="json")]
            manifest["template_reviews"] = [
                {
                    "lab_id": manifest["lab_id"],
                    "lab_revision": manifest["revision"],
                    "template_id": "read",
                    "template_revision": "1",
                    "review_reference": "fixture review",
                    "template_sha256": template.review_digest(),
                    "incidental_effects": ["request_counters"],
                }
            ]
            path.write_text(json.dumps(manifest))
            run_state(deployment_file, fixture.origin)

            async def spawn(action: str) -> asyncio.subprocess.Process:
                return await asyncio.create_subprocess_exec(
                    sys.executable,
                    "-c",
                    script,
                    fixture.origin,
                    str(deployment_file),
                    action,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )

            first = await spawn("request")
            try:
                await asyncio.wait_for(fixture.received.wait(), 10)
            finally:
                if first.returncode is None:
                    first.kill()
                stdout, stderr = await asyncio.wait_for(first.communicate(), 5)
            assert first.returncode is not None and first.returncode < 0
            assert not stdout
            first_id = stderr.decode().strip()
            assert first_id
            second = await spawn("exhaust")
            try:
                stdout, stderr = await asyncio.wait_for(second.communicate(), 10)
            finally:
                if second.returncode is None:
                    second.kill()
                    await second.wait()
            assert second.returncode == 0, stderr.decode()
            outcome = json.loads(stdout)
            assert outcome["run_id"] == stderr.decode().strip() != first_id
            assert outcome["termination_reason"] == "task_exhausted"
            assert outcome["requests_started"] == 0
            assert fixture.requests == [("GET", "/stall", b"")]

    asyncio.run(exercise())
