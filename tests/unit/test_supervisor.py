"""AR-07 real timers and dispatch gates, with no network access."""

import asyncio
import hashlib
import json
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

import pytest

from ctf_harness.config import inspect_configuration
from ctf_harness.contracts.enums import TaskStatus, TerminationReason
from ctf_harness.contracts.evidence import EvidenceMetadata, FlagMatch, RequestRecord
from ctf_harness.contracts.run import RunInputs, RunState, initial_state
from ctf_harness.contracts.session import SessionContextSnapshot
from ctf_harness.contracts.tasks import ToolResult
from ctf_harness.graph import GraphRunExecutor, _Controller, _GraphState
from ctf_harness.ports import (
    EvidenceWrite,
    ModelRequest,
    ModelResponse,
    RunDeadlineError,
    ToolCapturePort,
    ToolExecution,
)
from ctf_harness.sessions import empty_session_context
from ctf_harness.supervisor import SupervisionError
from ctf_harness.testing.capture import InMemoryEvidenceStore, ScriptedFlagMatcher
from ctf_harness.testing.scripted_model import ScriptedModel


def response(value: object) -> ModelResponse:
    return ModelResponse(content=json.dumps(value), model_id="offline", usage={})


class HangingModel:
    def __init__(self) -> None:
        self.calls = 0
        self.cancelled = False

    async def invoke(self, request: ModelRequest) -> ModelResponse:
        self.calls += 1
        try:
            await asyncio.Event().wait()
        finally:
            self.cancelled = True
        raise AssertionError("unreachable")


class InstrumentedTool:
    def __init__(
        self,
        *,
        mode: Literal["normal", "hang", "redirects", "subrequests"] = "normal",
        attempts: int = 1,
        slow_cancel: bool = False,
        slow_close: bool = False,
        bad_abort: bool = False,
    ) -> None:
        self.mode, self.attempts = mode, attempts
        self.slow_cancel, self.slow_close, self.bad_abort = slow_cancel, slow_close, bad_abort
        self.calls = 0
        self.abort_calls = 0
        self.close_calls = 0
        self.started: list[str] = []
        self.active = 0
        self.maximum = 0
        self.closed = False
        self.cancelled = False
        self.close_cancelled = False
        self.abort_at: float | None = None
        self.release = asyncio.Event()
        self.sink: ToolCapturePort | None = None

    def abort(self) -> None:
        self.abort_calls += 1
        self.abort_at = asyncio.get_running_loop().time()
        self.closed = True
        self.release.set()
        if self.bad_abort:
            raise RuntimeError("PRIVATE")

    def session_context(self, session_context_id: str) -> SessionContextSnapshot:
        return empty_session_context(session_context_id)

    async def close(self) -> None:
        self.close_calls += 1
        if self.slow_close:
            try:
                await asyncio.Event().wait()
            finally:
                self.close_cancelled = True

    async def execute(self, execution: ToolExecution, *, capture: ToolCapturePort) -> ToolResult:
        self.calls += 1
        self.sink = capture

        async def start(index: int) -> None:
            record = RequestRecord(
                request_id=f"{execution.task_id}-r-{index}",
                task_id=execution.task_id,
                invocation_id=execution.invocation_id,
                started_at=datetime.now(UTC),
                method="GET",
                url=f"http://example.invalid:8080/{index}",
            )

            async def dispatch() -> None:
                assert not self.closed
                self.started.append(record.request_id)
                self.active += 1
                self.maximum = max(self.maximum, self.active)
                try:
                    await asyncio.sleep(0.001)
                finally:
                    self.active -= 1

            await capture.dispatch_request(record, dispatch)

        if self.mode == "subrequests":
            await asyncio.gather(*(start(i) for i in range(self.attempts)), return_exceptions=True)
        else:
            for index in range(self.attempts):
                await start(index)
        content = b"FLAG partial"
        key = f"{execution.task_id}-e"
        capture.append_evidence(
            EvidenceWrite(
                content=content,
                metadata=EvidenceMetadata(
                    evidence_id=key,
                    captured_at=datetime.now(UTC),
                    task_id=execution.task_id,
                    invocation_id=execution.invocation_id,
                    content_hash=hashlib.sha256(content).hexdigest(),
                    artifact_location=f"memory:{key}",
                    kind="response_body",
                    media_type="text/plain",
                    encoding="utf-8",
                    stored_bytes=len(content),
                    truncated=True,
                ),
            )
        )
        if self.mode == "hang":
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                self.cancelled = True
                if not self.slow_cancel:
                    raise
                # Cancellation is stalled until independent transport abort occurs.
                await self.release.wait()
                await asyncio.sleep(0)
        return ToolResult(
            task_id=execution.task_id, invocation_id=execution.invocation_id, evidence_ids=(key,)
        )


class HangingMatcher(ScriptedFlagMatcher):
    def __init__(self) -> None:
        super().__init__()
        self.cancelled = False
        self.abort_calls = 0

    def abort(self) -> None:
        self.abort_calls += 1

    async def match(
        self, evidence: EvidenceWrite, *, pattern: str, timeout_seconds: float
    ) -> tuple[FlagMatch, ...]:
        try:
            await asyncio.Event().wait()
        finally:
            self.cancelled = True
        raise AssertionError("unreachable")


def state_for(deployment_file: Path, **limits: float | int) -> RunState:
    state = initial_state(
        "ar07",
        RunInputs(target_url="http://example.invalid:8080", max_iterations=20, flag_regex="FLAG"),
        inspect_configuration(deployment_file),
    )
    data = state.model_dump()
    data["config"]["deployment"]["limits"].update(
        {
            "model_call_seconds": 1.0,
            "tool_call_seconds": 1.0,
            "run_seconds": 3.0,
            "regex_seconds": 1.0,
            "cancellation_grace_seconds": 0.4,
            **limits,
        }
    )
    return RunState.model_validate(data)


def models(tasks: int = 1, *, browser: bool = False) -> tuple[ScriptedModel, ScriptedModel]:
    planner: list[ModelResponse] = []
    worker: list[ModelResponse] = []
    for index in range(1, tasks + 1):
        planner.append(
            response(
                {
                    "kind": "task",
                    "reasoning": "The assigned fixture template is the next useful action.",
                    "phase": "reconnaissance",
                    "transition_reason": "test",
                    "objective": "offline",
                    "task": {
                        "worker": "BrowserWorker" if browser else "HTTPWorker",
                        "vulnerability_class": "reconnaissance",
                        "template_id": "synthetic",
                        "template_revision": "1",
                        "inputs": {"step": index},
                        "evidence_dependencies": [],
                    },
                }
            )
        )
        worker.extend(
            [
                response(
                    {
                        "task_id": f"task-{index}",
                        "tool": {"kind": "browser", "steps": [{"operation": "capture_text"}]}
                        if browser
                        else {
                            "kind": "http",
                            "method": "GET",
                            "url": "http://example.invalid:8080",
                            "headers": {},
                        },
                    }
                ),
                response(
                    {
                        "task_id": f"task-{index}",
                        "assessment": "inconclusive",
                        "evidence_basis": "no_change",
                        "evidence_ids": [],
                        "explanation": "offline",
                    }
                ),
            ]
        )
    planner.append(
        response(
            {
                "kind": "task_exhausted",
                "reasoning": "The scheduled supervisor fixture is complete.",
                "reason": "done",
            }
        )
    )
    return ScriptedModel(planner), ScriptedModel(worker)


def executor(
    tool: InstrumentedTool, matcher: ScriptedFlagMatcher | None = None, tasks: int = 1
) -> GraphRunExecutor:
    browser = tool.mode == "subrequests"
    planner, worker = models(tasks, browser=browser)
    return GraphRunExecutor(
        planner=planner,
        http_worker=ScriptedModel([]) if browser else worker,
        browser_worker=worker if browser else ScriptedModel([]),
        tool=tool,
        evidence_store=InMemoryEvidenceStore(),
        flag_matcher=matcher or ScriptedFlagMatcher(),
    )


@pytest.mark.parametrize("stage", ["planner", "prepare", "interpret"])
def test_independent_model_deadlines(stage: str, deployment_file: Path) -> None:
    tool = InstrumentedTool()
    hanging = HangingModel()
    planner, worker = models()

    class StageModel:
        async def invoke(self, request: ModelRequest) -> ModelResponse:
            if request.output_schema_id == (
                "WorkerPreparation" if stage == "prepare" else "WorkerResult"
            ):
                return await hanging.invoke(request)
            return await worker.invoke(request)

    graph = GraphRunExecutor(
        planner=hanging if stage == "planner" else planner,
        http_worker=StageModel(),
        browser_worker=ScriptedModel([]),
        tool=tool,
        evidence_store=InMemoryEvidenceStore(),
        flag_matcher=ScriptedFlagMatcher(),
    )
    finished = asyncio.run(graph.run(state_for(deployment_file, model_call_seconds=0.04)))
    assert finished.termination_reason == TerminationReason.FATAL_ERROR
    assert hanging.calls == 1 and hanging.cancelled
    assert any(event.details.get("code") == "model_timeout" for event in finished.execution_events)
    assert tool.abort_calls == tool.close_calls == 1
    assert finished.iterations_used == {"planner": 1, "prepare": 2, "interpret": 4}[stage]


@pytest.mark.parametrize("slow_cancel", [False, True])
@pytest.mark.parametrize("run_deadline", [False, True])
def test_tool_deadline_retains_partial_captures_and_reports_within_grace(
    slow_cancel: bool,
    run_deadline: bool,
    deployment_file: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tool = InstrumentedTool(mode="hang", slow_cancel=slow_cancel)
    reported: list[float] = []
    original = _Controller.report

    async def report(controller: _Controller, data: _GraphState) -> _GraphState:
        result = await original(controller, data)
        reported.append(asyncio.get_running_loop().time())
        return result

    monkeypatch.setattr(_Controller, "report", report)
    limits = {"run_seconds": 0.15} if run_deadline else {"tool_call_seconds": 0.04}
    finished = asyncio.run(executor(tool).run(state_for(deployment_file, **limits)))
    assert finished.termination_reason == (
        TerminationReason.DEADLINE_EXCEEDED if run_deadline else TerminationReason.FATAL_ERROR
    )
    assert finished.requests_started == len(tool.started) == 1
    assert len(finished.evidence_index) == 1
    assert finished.tasks[0].status == TaskStatus.INTERRUPTED
    assert finished.tasks[0].assessment is None
    assert tool.cancelled and tool.active == 0
    assert tool.abort_calls == tool.close_calls == len(reported) == 1
    assert tool.abort_at is not None and reported[0] - tool.abort_at < 0.4
    assert any(event.kind == "matching_incomplete" for event in finished.execution_events)


@pytest.mark.parametrize("run_deadline", [False, True])
def test_matcher_deadline_does_not_block_event_loop(
    run_deadline: bool, deployment_file: Path
) -> None:
    matcher = HangingMatcher()
    tool = InstrumentedTool()
    limits = {"run_seconds": 0.15} if run_deadline else {"regex_seconds": 0.04}
    finished = asyncio.run(executor(tool, matcher).run(state_for(deployment_file, **limits)))
    assert finished.termination_reason == (
        TerminationReason.DEADLINE_EXCEEDED if run_deadline else TerminationReason.FATAL_ERROR
    )
    assert matcher.cancelled and matcher.abort_calls == 1
    assert len(finished.evidence_index) == finished.requests_started == 1
    assert not finished.flag_matches
    assert finished.tasks[0].assessment is None
    if not run_deadline:
        assert finished.tasks[0].error_code == "regex_timeout"


@pytest.mark.parametrize("mode", ["redirects", "subrequests"])
def test_redirect_and_browser_request_floods_are_gated(mode: str, deployment_file: Path) -> None:
    tool = InstrumentedTool(mode="redirects" if mode == "redirects" else "subrequests", attempts=12)
    finished = asyncio.run(
        executor(tool).run(state_for(deployment_file, target_requests_per_run=3))
    )
    assert finished.termination_reason == TerminationReason.REQUEST_LIMIT
    assert finished.requests_started == len(finished.request_records) == len(tool.started) == 3
    assert len(set(tool.started)) == 3
    assert tool.active == 0 and tool.closed
    assert tool.maximum == (3 if mode == "subrequests" else 1)
    assert finished.tasks[0].assessment is None


def test_budget_is_shared_across_tool_invocations(deployment_file: Path) -> None:
    tool = InstrumentedTool()
    finished = asyncio.run(
        executor(tool, tasks=3).run(state_for(deployment_file, target_requests_per_run=2))
    )
    assert finished.termination_reason == TerminationReason.REQUEST_LIMIT
    assert tool.calls == 2 and len(tool.started) == finished.requests_started == 2
    assert finished.tasks[0].status == TaskStatus.COMPLETED
    assert finished.tasks[1].status == TaskStatus.INTERRUPTED


def test_stalled_close_is_cancelled_within_shared_grace(deployment_file: Path) -> None:
    tool = InstrumentedTool(slow_close=True)
    finished = asyncio.run(
        executor(tool).run(state_for(deployment_file, cancellation_grace_seconds=0.08))
    )
    assert finished.status.value == "finished"
    assert tool.closed and tool.close_cancelled
    assert tool.abort_calls == tool.close_calls == 1


def test_abort_failure_never_claims_completion(deployment_file: Path) -> None:
    tool = InstrumentedTool(bad_abort=True)
    graph = executor(tool)
    state = state_for(deployment_file)
    with pytest.raises(SupervisionError, match="adapter_abort_failed"):
        asyncio.run(graph.run(state))
    assert tool.abort_calls == 1
    with pytest.raises(SupervisionError, match="executor_unusable"):
        asyncio.run(graph.run(state))


def test_expired_before_first_node_starts(deployment_file: Path) -> None:
    tool = InstrumentedTool()
    finished = asyncio.run(executor(tool).run(state_for(deployment_file, run_seconds=0.000001)))
    assert finished.termination_reason == TerminationReason.DEADLINE_EXCEEDED
    assert finished.iterations_used == tool.calls == 0
    assert tool.closed


def test_no_pending_tasks_after_cancellation(deployment_file: Path) -> None:
    async def exercise() -> None:
        before = asyncio.all_tasks()
        await executor(InstrumentedTool(mode="hang", slow_cancel=True)).run(
            state_for(deployment_file, tool_call_seconds=0.03)
        )
        await asyncio.sleep(0)
        assert not (asyncio.all_tasks() - before)

    asyncio.run(exercise())


def test_process_exits_after_hanging_adapter_timeout() -> None:
    # Subprocess shutdown also cancels remaining asyncio tasks; leaked stalled work would hang here.
    script = """
import asyncio
from pathlib import Path
from ctf_harness.config import inspect_configuration
from ctf_harness.contracts.run import RunInputs, initial_state, RunState
from ctf_harness.graph import GraphRunExecutor
from ctf_harness.testing.scripted_model import ScriptedModel
from ctf_harness.testing.scripted_tool import ScriptedTool
class Hanging:
    async def invoke(self, request):
        await asyncio.Event().wait()
state = initial_state(
    'process', RunInputs(target_url='http://example.invalid:8080',
                         max_iterations=8, flag_regex='FLAG'),
    inspect_configuration(Path('config/deployment.example.toml')))

data = state.model_dump()
data['config']['deployment']['limits']['model_call_seconds'] = 0.03
state = RunState.model_validate(data)
graph = GraphRunExecutor(
    planner=Hanging(), http_worker=ScriptedModel([]),
    browser_worker=ScriptedModel([]), tool=ScriptedTool([]))
result = asyncio.run(graph.execute(state))
assert result.diagnostic_code == 'model_timeout'
print(result.termination_reason.value)
"""
    result = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, text=True, check=True, timeout=10
    )
    assert result.stdout.strip() == "fatal_error"


def test_run_deadline_outranks_long_model_budget(deployment_file: Path) -> None:
    tool = InstrumentedTool()
    hanging = HangingModel()
    graph = GraphRunExecutor(
        planner=hanging, http_worker=ScriptedModel([]), browser_worker=ScriptedModel([]), tool=tool
    )
    finished = asyncio.run(graph.run(state_for(deployment_file, run_seconds=0.3)))
    assert finished.termination_reason == TerminationReason.DEADLINE_EXCEEDED
    assert hanging.cancelled and tool.closed
    assert any(event.details.get("code") == "run_deadline" for event in finished.execution_events)


def test_close_can_cross_run_deadline_without_reopening_transport(deployment_file: Path) -> None:
    # The guard's selected reason stays immutable while already-aborted resources close.
    tool = InstrumentedTool(slow_close=True)
    finished = asyncio.run(
        executor(tool).run(
            state_for(deployment_file, run_seconds=0.15, cancellation_grace_seconds=0.4)
        )
    )
    assert finished.termination_reason == TerminationReason.TASK_EXHAUSTED
    assert tool.closed and tool.close_cancelled
    assert tool.abort_calls == tool.close_calls == 1


def test_abort_stops_late_dispatch_during_cancel(deployment_file: Path) -> None:
    class LateTool(InstrumentedTool):
        blocked = False

        async def execute(
            self, execution: ToolExecution, *, capture: ToolCapturePort
        ) -> ToolResult:
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                record = RequestRecord(
                    request_id="late",
                    task_id=execution.task_id,
                    invocation_id=execution.invocation_id,
                    started_at=datetime.now(UTC),
                    method="GET",
                    url="http://example.invalid:8080",
                )

                async def dispatch() -> None:
                    raise AssertionError("late request dispatched")

                try:
                    await capture.dispatch_request(record, dispatch)
                except RunDeadlineError:
                    self.blocked = True
                raise
            raise AssertionError("unreachable")

    tool = LateTool()
    finished = asyncio.run(executor(tool).run(state_for(deployment_file, tool_call_seconds=0.03)))
    assert finished.termination_reason == TerminationReason.FATAL_ERROR
    assert tool.blocked and not finished.request_records


def test_nonsettling_adapter_fails_without_reporting(deployment_file: Path) -> None:
    async def exercise() -> None:
        release = asyncio.Event()
        before = asyncio.all_tasks()

        class BrokenTool(InstrumentedTool):
            async def execute(
                self, execution: ToolExecution, *, capture: ToolCapturePort
            ) -> ToolResult:
                try:
                    await asyncio.Event().wait()
                except asyncio.CancelledError:
                    # Deliberately violates abort contract; test releases it after failure.
                    await release.wait()
                return ToolResult(
                    task_id=execution.task_id,
                    invocation_id=execution.invocation_id,
                    evidence_ids=(),
                )

        tool = BrokenTool()
        try:
            with pytest.raises(SupervisionError, match="adapter_did_not_settle"):
                await executor(tool).run(
                    state_for(
                        deployment_file, tool_call_seconds=0.02, cancellation_grace_seconds=0.08
                    )
                )
        finally:
            release.set()
            await asyncio.sleep(0)
            pending = asyncio.all_tasks() - before
            if pending:
                await asyncio.wait_for(asyncio.gather(*pending), timeout=1)
        assert tool.closed

    asyncio.run(exercise())
