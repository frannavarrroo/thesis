"""AR-06: retained tool data precedes guards, including interrupted invocations."""

import asyncio
import hashlib
import json
import sys
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

import pytest

from ctf_harness.capture import CaptureError
from ctf_harness.cli import main
from ctf_harness.config import inspect_configuration
from ctf_harness.contracts.enums import TaskStatus, TerminationReason, Worker
from ctf_harness.contracts.evidence import (
    EvidenceMetadata,
    EvidenceReference,
    FlagMatch,
    RequestRecord,
)
from ctf_harness.contracts.labs import ValidationObservable, ValidationProcedure
from ctf_harness.contracts.run import RunInputs, RunState, initial_state
from ctf_harness.contracts.session import SessionContextSnapshot
from ctf_harness.contracts.tasks import ToolResult
from ctf_harness.graph import GraphRunExecutor, _Controller, _GraphState
from ctf_harness.grounding import matches_registered_observable, observations_for
from ctf_harness.ports import (
    EvidenceStore,
    EvidenceWrite,
    FlagMatcher,
    ModelResponse,
    RequestLimitError,
    RunDeadlineError,
    ToolCapturePort,
    ToolExecution,
    ToolTimeoutError,
)
from ctf_harness.regex_matcher import PythonRegexFlagMatcher
from ctf_harness.runtime import RunOutcome
from ctf_harness.sessions import empty_session_context
from ctf_harness.testing.capture import InMemoryEvidenceStore, ScriptedFlagMatcher
from ctf_harness.testing.scripted_model import ScriptedModel


def evidence(
    key: str = "e-1",
    content: bytes = b"prefix FLAG suffix",
    *,
    kind: str = "response_body",
    media: str = "text/plain",
) -> EvidenceWrite:
    return EvidenceWrite(
        metadata=EvidenceMetadata.model_validate(
            {
                "evidence_id": key,
                "captured_at": datetime.now(UTC),
                "task_id": "task-1",
                "invocation_id": "invocation-3",
                "content_hash": hashlib.sha256(content).hexdigest(),
                "artifact_location": f"memory:{key}",
                "kind": kind,
                "media_type": media,
                "encoding": "utf-8",
                "stored_bytes": len(content),
                "truncated": True,
            }
        ),
        content=content,
    )


def request(key: str = "r-1") -> RequestRecord:
    return RequestRecord(
        request_id=key,
        task_id="task-1",
        invocation_id="invocation-3",
        started_at=datetime.now(UTC),
        method="GET",
        url="http://example.invalid:8080",
    )


def match(key: str = "e-1", start: int = 7, end: int = 11, text: str = "FLAG") -> FlagMatch:
    return FlagMatch(evidence_id=key, start=start, end=end, text=text)


def response(value: object) -> ModelResponse:
    return ModelResponse(content=json.dumps(value), model_id="scripted", usage={})


Action = RequestRecord | EvidenceWrite | Exception | Callable[[ToolCapturePort], None]


class CapturingTool:
    def __init__(self, actions: list[Action], result: ToolResult | None = None) -> None:
        self.actions = actions
        self.result = result or ToolResult(
            task_id="task-1", invocation_id="invocation-3", evidence_ids=()
        )
        self.close_calls = 0
        self.calls = 0
        self.sink: ToolCapturePort | None = None

    async def execute(self, execution: ToolExecution, *, capture: ToolCapturePort) -> ToolResult:
        self.calls += 1
        self.sink = capture
        for action in self.actions:
            if isinstance(action, Exception):
                raise action
            if isinstance(action, RequestRecord):
                await capture.dispatch_request(action, _dispatch)
            elif isinstance(action, EvidenceWrite):
                capture.append_evidence(action)
            else:
                action(capture)
        return self.result

    def abort(self) -> None:
        pass

    def session_context(self, session_context_id: str) -> SessionContextSnapshot:
        return empty_session_context(session_context_id)

    async def close(self) -> None:
        self.close_calls += 1


def setup_graph(
    deployment_file: Path,
    actions: list[Action],
    *,
    worker: Worker = Worker.HTTP,
    maximum: int = 20,
    request_maximum: int = 100,
    matcher: FlagMatcher | None = None,
    store: EvidenceStore | None = None,
    tool_result: ToolResult | None = None,
    configured: bool = True,
    interpretation_fields: dict[str, object] | None = None,
) -> tuple[GraphRunExecutor, RunState, ScriptedModel, ScriptedModel, CapturingTool, EvidenceStore]:
    deployment_file.write_text(
        deployment_file.read_text().replace(
            "target_requests_per_run = 100", f"target_requests_per_run = {request_maximum}"
        )
    )
    state = initial_state(
        "run-ar06",
        RunInputs(
            target_url="http://example.invalid:8080", max_iterations=maximum, flag_regex="FLAG"
        ),
        inspect_configuration(deployment_file),
    )
    planner = ScriptedModel(
        [
            response(
                {
                    "kind": "task",
                    "reasoning": "Read the assigned fixture before interpreting its result.",
                    "phase": "reconnaissance",
                    "transition_reason": "test",
                    "objective": "offline capture",
                    "task": {
                        "worker": worker.value,
                        "vulnerability_class": "reconnaissance",
                        "template_id": "synthetic",
                        "template_revision": "1",
                        "inputs": {},
                        "evidence_dependencies": [],
                    },
                }
            ),
            response(
                {
                    "kind": "task_exhausted",
                    "reasoning": "No capture fixture action remains.",
                    "reason": "done",
                }
            ),
        ]
    )
    specification: object = (
        {"kind": "http", "method": "GET", "url": state.config.inputs.target_url, "headers": {}}
        if worker == Worker.HTTP
        else {"kind": "browser", "steps": [{"operation": "capture_text"}]}
    )
    assigned = ScriptedModel(
        [
            response({"task_id": "task-1", "tool": specification}),
            response(
                {
                    "task_id": "task-1",
                    "assessment": "inconclusive",
                    "evidence_basis": "no_change",
                    "evidence_ids": ["e-1"],
                    "explanation": "offline assessment",
                    **(interpretation_fields or {}),
                }
            ),
        ]
    )
    tool = CapturingTool(actions, tool_result)
    actual_store = store if store is not None else InMemoryEvidenceStore()
    executor = GraphRunExecutor(
        planner=planner,
        http_worker=assigned if worker == Worker.HTTP else ScriptedModel([]),
        browser_worker=assigned if worker == Worker.BROWSER else ScriptedModel([]),
        tool=tool,
        evidence_store=actual_store if configured else None,
        flag_matcher=(matcher if matcher is not None else ScriptedFlagMatcher())
        if configured
        else None,
    )
    return executor, state, planner, assigned, tool, actual_store


@pytest.mark.parametrize("worker", [Worker.HTTP, Worker.BROWSER])
@pytest.mark.parametrize(
    "stop",
    [
        "flag",
        "iteration",
        "requests",
        "tool_timeout",
        "deadline",
        "request_signal",
        "partial_error",
        "exception",
    ],
)
def test_stop_after_tool_retains_data(
    stop: str,
    worker: Worker,
    deployment_file: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    actions: list[Action] = [request(), evidence()]
    exceptions: dict[str, Exception] = {
        "tool_timeout": ToolTimeoutError("PRIVATE"),
        "deadline": RunDeadlineError("PRIVATE"),
        "request_signal": RequestLimitError("PRIVATE"),
        "exception": RuntimeError("PRIVATE"),
    }
    if stop in exceptions:
        actions.append(exceptions[stop])
    error_result = (
        ToolResult(
            task_id="task-1",
            invocation_id="invocation-3",
            evidence_ids=("e-1",),
            error_code="partial_response",
        )
        if stop == "partial_error"
        else None
    )
    matcher = ScriptedFlagMatcher({"e-1": (match(),)} if stop == "flag" else {})
    executor, state, planner, assigned, tool, store = setup_graph(
        deployment_file,
        actions,
        worker=worker,
        maximum=3 if stop == "iteration" else 20,
        request_maximum=1 if stop == "requests" else 100,
        matcher=matcher,
        tool_result=error_result,
    )
    seen: list[RunState] = []
    reports: list[RunOutcome] = []
    original_guard, original_report = _Controller.guard, _Controller.report

    async def guard(controller: _Controller, data: _GraphState) -> _GraphState:
        if data["snapshot"].iterations_used == 3:
            seen.append(data["snapshot"])
        return await original_guard(controller, data)

    async def report(controller: _Controller, data: _GraphState) -> _GraphState:
        reported = await original_report(controller, data)
        assert reported["outcome"] is not None
        reports.append(reported["outcome"])
        return reported

    monkeypatch.setattr(_Controller, "guard", guard)
    monkeypatch.setattr(_Controller, "report", report)
    terminal = asyncio.run(executor.run(state))
    expected = {
        "flag": "flag_found",
        "iteration": "iteration_limit",
        "requests": "request_limit",
        "tool_timeout": "fatal_error",
        "deadline": "deadline_exceeded",
        "request_signal": "request_limit",
        "partial_error": "fatal_error",
        "exception": "fatal_error",
    }[stop]
    assert terminal.termination_reason is not None and terminal.termination_reason.value == expected
    assert terminal.tasks[0].status == TaskStatus.INTERRUPTED
    assert terminal.tasks[0].interruption_reason == expected
    assert terminal.tasks[0].assessment is terminal.last_worker_result is None
    assert terminal.active_task_id is None
    assert terminal.tasks[0].tool_result is not None
    assert terminal.tasks[0].tool_result.evidence_ids == ("e-1",)
    assert len(planner.calls) == len(assigned.calls) == tool.calls == tool.close_calls == 1
    assert len(seen) == len(reports) == 1
    assert seen[0].requests_started == terminal.requests_started == 1
    assert len(seen[0].evidence_index) == len(terminal.evidence_index) == 1
    assert seen[0].termination_reason is None  # already committed before stop selection
    assert seen[0].flag_matches == terminal.flag_matches
    assert reports[0].tasks == terminal.tasks
    assert reports[0].evidence_index == terminal.evidence_index
    assert reports[0].request_records == terminal.request_records
    assert reports[0].flag_matches == terminal.flag_matches
    assert reports[0].report is not None
    assert reports[0].report.counters.iterations_used == terminal.iterations_used
    assert reports[0].report.counters.requests_started == terminal.requests_started
    if stop == "flag":
        assert reports[0].report.flag is not None
    else:
        assert reports[0].report.flag is None
    assert reports[0].report.capture.truncated_evidence_ids == ("e-1",)
    assert store.read(EvidenceReference(evidence_id="e-1")) == b"prefix FLAG suffix"
    assert "PRIVATE" not in terminal.model_dump_json()
    kinds = [event.kind for event in terminal.execution_events]
    committed = kinds.index("evidence_committed")
    assert kinds[committed + 1 :].index("guard") < kinds[committed + 1 :].index("report")
    assert terminal.flag_matches == ((match(),) if stop == "flag" else ())
    assert matcher.calls[0][1:] == ("FLAG", state.config.deployment.limits.regex_seconds)


@pytest.mark.parametrize("stop", [ToolTimeoutError(), RuntimeError(), RequestLimitError()])
def test_flag_beats_error_and_last_iteration(stop: Exception, deployment_file: Path) -> None:
    executor, state, _, assigned, _, _ = setup_graph(
        deployment_file,
        [request(), evidence(), stop],
        maximum=3,
        request_maximum=1,
        matcher=ScriptedFlagMatcher({"e-1": (match(),)}),
    )
    terminal = asyncio.run(executor.run(state))
    assert terminal.termination_reason == TerminationReason.FLAG_FOUND
    assert terminal.tasks[0].interruption_reason == "flag_found"
    assert terminal.tasks[0].error_code is not None
    assert len(assigned.calls) == 1


def test_partial_captures_survive_invalid_returned_ids(deployment_file: Path) -> None:
    invalid = ToolResult(task_id="wrong", invocation_id="invocation-3", evidence_ids=())
    executor, state, _, _, _, store = setup_graph(
        deployment_file, [request(), evidence()], tool_result=invalid
    )
    terminal = asyncio.run(executor.run(state))
    assert terminal.termination_reason == TerminationReason.INVALID_OUTPUT
    assert terminal.tasks[0].status == TaskStatus.INTERRUPTED
    assert len(terminal.evidence_index) == terminal.requests_started == 1
    assert store.read(EvidenceReference(evidence_id="e-1")) == evidence().content


@pytest.mark.parametrize(
    "bad", ["hash", "length", "owner", "evidence_duplicate", "request_duplicate"]
)
def test_invalid_capture_preserves_prior_commits(bad: str, deployment_file: Path) -> None:
    first = evidence()
    second = evidence("e-2")
    updates: dict[str, dict[str, object]] = {
        "hash": {"content_hash": "0" * 64},
        "length": {"stored_bytes": 0},
        "owner": {"invocation_id": "wrong"},
    }
    actions: list[Action] = [request(), first]
    if bad in updates:
        second = second.model_copy(
            update={"metadata": second.metadata.model_copy(update=updates[bad])}
        )
        actions.append(second)
    elif bad == "evidence_duplicate":
        actions.append(first)
    else:
        actions.append(request())
    executor, state, _, assigned, _, store = setup_graph(deployment_file, actions)
    terminal = asyncio.run(executor.run(state))
    assert terminal.termination_reason == TerminationReason.FATAL_ERROR
    assert [item.evidence_id for item in terminal.evidence_index] == ["e-1"]
    assert terminal.requests_started == 1 and len(assigned.calls) == 1
    assert store.read(EvidenceReference(evidence_id="e-1")) == first.content


class FailingStore(InMemoryEvidenceStore):
    def append(self, evidence: EvidenceWrite) -> None:
        if evidence.metadata.evidence_id == "e-2":
            raise OSError("PRIVATE")
        super().append(evidence)


def test_persistence_failure_retains_earlier_capture(deployment_file: Path) -> None:
    executor, state, _, _, _, store = setup_graph(
        deployment_file,
        [request(), evidence(), evidence("e-2")],
        store=FailingStore(),
    )
    terminal = asyncio.run(executor.run(state))
    assert terminal.termination_reason == TerminationReason.FATAL_ERROR
    assert terminal.tasks[0].error_code == "evidence_store_failed"
    assert [item.evidence_id for item in terminal.evidence_index] == ["e-1"]
    assert store.read(EvidenceReference(evidence_id="e-1")) == evidence().content
    assert "PRIVATE" not in terminal.model_dump_json()


@pytest.mark.parametrize(
    "bad_match",
    [
        match("missing"),
        match(end=100),
        match(text="FAKE"),
    ],
)
def test_ungrounded_match_cannot_set_flag(bad_match: FlagMatch, deployment_file: Path) -> None:
    executor, state, _, _, _, _ = setup_graph(
        deployment_file,
        [request(), evidence()],
        matcher=ScriptedFlagMatcher({"e-1": (bad_match,)}),
    )
    terminal = asyncio.run(executor.run(state))
    assert terminal.termination_reason == TerminationReason.FATAL_ERROR
    assert not terminal.flag_matches and terminal.evidence_index
    assert terminal.tasks[0].error_code == "flag_matcher_failed"


def test_first_match_stops_later_matching(deployment_file: Path) -> None:
    matcher = ScriptedFlagMatcher({"e-1": (match(),), "e-2": RuntimeError("PRIVATE")})
    executor, state, _, _, _, _ = setup_graph(
        deployment_file,
        [request(), evidence(), evidence("e-2")],
        matcher=matcher,
    )
    terminal = asyncio.run(executor.run(state))
    assert terminal.termination_reason == TerminationReason.FLAG_FOUND
    assert terminal.flag_matches == (match(),)
    assert len(terminal.evidence_index) == 2
    assert len(matcher.calls) == 1
    assert terminal.tasks[0].error_code is None


def test_missing_dependencies_do_not_silently_drop_evidence(deployment_file: Path) -> None:
    executor, state, _, _, _, _ = setup_graph(
        deployment_file,
        [request(), evidence()],
        configured=False,
    )
    terminal = asyncio.run(executor.run(state))
    assert terminal.termination_reason == TerminationReason.FATAL_ERROR
    assert terminal.tasks[0].error_code == "capture_not_configured"
    assert terminal.requests_started == 1 and not terminal.evidence_index


def test_successful_capture_continues_to_interpretation(deployment_file: Path) -> None:
    executor, state, planner, assigned, tool, _ = setup_graph(
        deployment_file, [request(), evidence()]
    )
    terminal = asyncio.run(executor.run(state))
    assert terminal.termination_reason == TerminationReason.TASK_EXHAUSTED
    assert terminal.tasks[0].status == TaskStatus.COMPLETED
    assert terminal.tasks[0].assessment is not None
    assert terminal.tasks[0].assessment.evidence_ids == ("e-1",)
    assert len(planner.calls) == len(assigned.calls) == 2
    assert tool.close_calls == 1
    assert tool.sink is not None
    with pytest.raises(CaptureError, match="capture_closed"):
        asyncio.run(tool.sink.dispatch_request(request("late"), _dispatch))
    assert terminal.requests_started == 1


def test_execute_outcome_serializes_retained_data(deployment_file: Path) -> None:
    executor, state, _, _, _, store = setup_graph(
        deployment_file,
        [request(), evidence(), ToolTimeoutError()],
    )
    outcome = asyncio.run(executor.execute(state))
    assert RunOutcome.model_validate_json(outcome.model_dump_json()) == outcome
    assert outcome.tasks[0].status == TaskStatus.INTERRUPTED
    assert outcome.evidence_index[0].evidence_id == "e-1"
    assert outcome.request_records[0].request_id == "r-1"
    assert outcome.requests_started == 1
    assert outcome.regex_metadata is not None
    assert outcome.regex_metadata.engine == "scripted"
    assert outcome.report is not None
    assert outcome.report.tasks == outcome.tasks
    assert outcome.report.evidence_index == outcome.evidence_index
    assert outcome.report.errors[0].code == "tool_timeout"
    assert store.read(EvidenceReference(evidence_id="e-1"))


def test_store_references_immutable_bytes_and_duplicate_rejection() -> None:
    store = InMemoryEvidenceStore()
    item = evidence(content="é FLAG ".encode())
    store.append(item)
    with pytest.raises(ValueError, match="duplicate"):
        store.append(item)
    assert store.read(EvidenceReference(evidence_id="e-1")) == item.content
    assert store.read(EvidenceReference(evidence_id="e-1", start=2, end=6)) == b"FLAG"
    assert (
        store.read(EvidenceReference(evidence_id="e-1", start=3, end=7, offset_unit="byte"))
        == b"FLAG"
    )
    with pytest.raises(ValueError, match="offsets"):
        store.read(EvidenceReference(evidence_id="e-1", start=0, end=100))


@pytest.mark.parametrize(
    ("kind", "media", "eligible"),
    [
        ("response_body", "text/plain; charset=utf-8", True),
        ("dom_text", "text/html", True),
        ("response_body", "image/png", False),
        ("network_event", "text/plain", False),
        ("tool_result", "text/plain", False),
    ],
)
def test_only_eligible_captures_reach_matcher(
    kind: str,
    media: str,
    eligible: bool,
    deployment_file: Path,
) -> None:
    matcher = ScriptedFlagMatcher({"e-1": (match(),)})
    executor, state, _, _, _, _ = setup_graph(
        deployment_file,
        [evidence(kind=kind, media=media)],
        matcher=matcher,
    )
    terminal = asyncio.run(executor.run(state))
    assert bool(terminal.flag_matches) == eligible
    assert len(matcher.calls) == int(eligible)


def test_match_text_preserves_whitespace_and_unicode(deployment_file: Path) -> None:
    value = "é FLAG "
    grounded = match(start=1, end=len(value), text=" FLAG ")
    executor, state, _, _, _, _ = setup_graph(
        deployment_file,
        [evidence(content=value.encode())],
        matcher=ScriptedFlagMatcher({"e-1": (grounded,)}),
    )
    terminal = asyncio.run(executor.run(state))
    assert terminal.flag_matches == (grounded,)


def test_real_matcher_records_metadata_and_selects_first_evidence(
    deployment_file: Path,
) -> None:
    executor, state, _, _, _, _ = setup_graph(
        deployment_file,
        [
            evidence("e-1", b"later FLAG"),
            evidence("e-2", b"FLAG earlier"),
        ],
        matcher=PythonRegexFlagMatcher(),
    )
    terminal = asyncio.run(executor.run(state))
    assert terminal.termination_reason == TerminationReason.FLAG_FOUND
    assert terminal.regex_metadata is not None
    assert terminal.regex_metadata.engine == "python-re"
    assert terminal.regex_metadata.flags == ()
    assert len(terminal.flag_matches) == 1
    match_value = terminal.flag_matches[0]
    assert match_value.evidence_id == "e-1"
    assert (match_value.start, match_value.end, match_value.text) == (6, 10, "FLAG")
    assert terminal.evidence_index[0].truncated


def test_real_matcher_ignores_zero_length_lookahead(deployment_file: Path) -> None:
    executor, state, _, _, _, _ = setup_graph(
        deployment_file,
        [evidence(content=b"FLAG")],
        matcher=PythonRegexFlagMatcher(),
    )
    data = state.model_dump()
    data["config"]["inputs"]["flag_regex"] = "(?=FLAG)"
    state = RunState.model_validate(data)
    terminal = asyncio.run(executor.run(state))
    assert not terminal.flag_matches
    assert terminal.termination_reason == TerminationReason.TASK_EXHAUSTED


def test_real_matcher_timeout_is_fatal(
    deployment_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    matcher = PythonRegexFlagMatcher()
    monkeypatch.setattr(
        matcher,
        "worker_command",
        lambda: [sys.executable, "-c", "import time; time.sleep(30)"],
    )
    executor, state, _, _, _, _ = setup_graph(
        deployment_file,
        [evidence(content=b"FLAG")],
        matcher=matcher,
    )
    terminal = asyncio.run(executor.run(state))
    assert terminal.termination_reason == TerminationReason.FATAL_ERROR
    assert terminal.tasks[0].error_code == "regex_timeout"


def test_flag_returned_with_partial_transport_error(deployment_file: Path) -> None:
    partial = ToolResult(
        task_id="task-1",
        invocation_id="invocation-3",
        evidence_ids=("e-1",),
        error_code="transport_failed",
    )
    executor, state, _, assigned, _, _ = setup_graph(
        deployment_file,
        [request(), evidence()],
        tool_result=partial,
        matcher=ScriptedFlagMatcher({"e-1": (match(),)}),
        maximum=3,
    )
    terminal = asyncio.run(executor.run(state))
    assert terminal.termination_reason == TerminationReason.FLAG_FOUND
    assert terminal.tasks[0].tool_result == partial
    assert terminal.tasks[0].error_code == "transport_failed"
    assert terminal.tasks[0].interruption_reason == "flag_found"
    assert len(assigned.calls) == 1


def test_later_bad_match_does_not_erase_valid_match(deployment_file: Path) -> None:
    executor, state, _, _, _, _ = setup_graph(
        deployment_file,
        [evidence()],
        matcher=ScriptedFlagMatcher({"e-1": (match(), match(start=12, end=13, text="X"))}),
    )
    terminal = asyncio.run(executor.run(state))
    assert terminal.termination_reason == TerminationReason.FLAG_FOUND
    assert terminal.flag_matches == (match(),)
    assert terminal.tasks[0].error_code is None


def test_capture_error_is_latched_when_tool_swallows_it(deployment_file: Path) -> None:
    def swallow_duplicate(capture: ToolCapturePort) -> None:
        try:
            capture.append_evidence(evidence())
        except CaptureError:
            pass

    executor, state, _, _, _, _ = setup_graph(
        deployment_file,
        [request(), evidence(), swallow_duplicate],
    )
    terminal = asyncio.run(executor.run(state))
    assert terminal.termination_reason == TerminationReason.FATAL_ERROR
    assert terminal.tasks[0].error_code == "duplicate_evidence_id"
    assert len(terminal.evidence_index) == terminal.requests_started == 1


def test_request_ownership_failure_preserves_previous_records(deployment_file: Path) -> None:
    foreign = request("r-2").model_copy(update={"task_id": "other-task"})
    executor, state, _, _, _, _ = setup_graph(deployment_file, [request(), evidence(), foreign])
    terminal = asyncio.run(executor.run(state))
    assert terminal.termination_reason == TerminationReason.FATAL_ERROR
    assert terminal.tasks[0].error_code == "capture_owner_mismatch"
    assert terminal.requests_started == len(terminal.request_records) == 1


def test_uncaptured_evidence_reference_cannot_be_committed(deployment_file: Path) -> None:
    invalid = ToolResult(task_id="task-1", invocation_id="invocation-3", evidence_ids=("invented",))
    executor, state, _, _, _, _ = setup_graph(
        deployment_file, [request(), evidence()], tool_result=invalid
    )
    terminal = asyncio.run(executor.run(state))
    assert terminal.termination_reason == TerminationReason.INVALID_OUTPUT
    assert terminal.tasks[0].tool_result is None
    assert terminal.tasks[0].status == TaskStatus.INTERRUPTED
    assert len(terminal.evidence_index) == 1


async def _dispatch() -> None:
    pass


def test_storage_failure_with_flag_exits_unsuccessfully(
    deployment_file: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    executor, _, planner, worker, tool, _ = setup_graph(
        deployment_file,
        [request(), evidence(), evidence("e-2")],
        matcher=ScriptedFlagMatcher({"e-1": (match(),)}),
        store=FailingStore(),
    )
    monkeypatch.setenv("CTF_HARNESS_CONFIG", str(deployment_file))
    assert (
        main(
            [
                "run",
                "--target-url",
                "http://example.invalid:8080",
                "--max-iterations",
                "20",
                "--flag-regex",
                "FLAG",
            ],
            executor=executor,
        )
        == 1
    )
    captured = capsys.readouterr()
    assert "PLANNER · iteration 1 · reconnaissance · offline capture" in captured.out
    outcome = json.loads(captured.err)
    assert outcome["termination_reason"] == "flag_found"
    assert outcome["evidence_storage_failed"] is True
    assert outcome["flag_matches"][0]["evidence_id"] == "e-1"
    assert outcome["requests_started"] == 1
    assert len(planner.calls) == len(worker.calls) == tool.calls == tool.close_calls == 1


@pytest.mark.parametrize("case", ["valid", "invented", "missing", "bounds", "corrupt"])
def test_observations_commit_only_grounded_spans(deployment_file: Path, case: str) -> None:
    class CorruptStore(InMemoryEvidenceStore):
        reads = 0

        def read(self, reference: EvidenceReference) -> bytes:
            self.reads += 1
            return super().read(reference) if self.reads == 1 else b"altered"

    span = {"evidence_id": "e-1", "start": 6, "end": 12}
    spans = [span]
    fields: dict[str, object] = {"observation_spans": spans}
    if case == "invented":
        fields["observations"] = [{"statement": "invented"}]
    if case == "missing":
        spans.append({**span, "evidence_id": "missing"})
    if case == "bounds":
        spans.append({**span, "end": 9999})
    executor, state, planner, _, tool, _ = setup_graph(
        deployment_file,
        [evidence()],
        interpretation_fields=fields,
        store=CorruptStore() if case == "corrupt" else None,
    )
    terminal = asyncio.run(executor.run(state))
    assert not terminal.request_records and tool.calls == 1
    if case == "valid":
        assert terminal.termination_reason == TerminationReason.TASK_EXHAUSTED
        (observation,) = terminal.observations
        assert observation.statement == " FLAG "
    else:
        assert terminal.termination_reason == TerminationReason.INVALID_OUTPUT
        assert not terminal.observations and len(planner.calls) == 1


def test_zero_length_interpretation_span_is_treated_as_no_observation(
    deployment_file: Path,
) -> None:
    executor, state, _, _, _, store = setup_graph(deployment_file, [evidence()])
    terminal = asyncio.run(executor.run(state))
    task = terminal.tasks[0]
    assert task.assessment is not None
    result = task.assessment.model_copy(
        update={
            "observation_spans": (EvidenceReference(evidence_id="e-1", start=0, end=0),),
        }
    )
    assert observations_for(terminal, task, result, store) == ()


def test_unique_textual_evidence_fills_missing_span_evidence_id(
    deployment_file: Path,
) -> None:
    executor, state, _, _, _, _ = setup_graph(
        deployment_file,
        [evidence()],
        interpretation_fields={
            "observation_spans": [{"start": 7, "end": 11}],
        },
    )
    terminal = asyncio.run(executor.run(state))
    assert terminal.termination_reason == TerminationReason.TASK_EXHAUSTED
    (observation,) = terminal.observations
    assert observation.statement == "FLAG"
    assert observation.evidence[0].evidence_id == "e-1"


def test_observable_requires_exact_registered_capture(deployment_file: Path) -> None:
    item = evidence(content=b"fixture marker")
    item = EvidenceWrite(
        metadata=item.metadata.model_copy(update={"truncated": False}),
        content=item.content,
    )
    executor, state, _, _, _, store = setup_graph(deployment_file, [item])
    terminal = asyncio.run(executor.run(state))
    inspection = inspect_configuration(deployment_file)
    (lab,) = inspection.labs
    (task,) = terminal.tasks
    procedure = ValidationProcedure(
        procedure_id="fixture",
        revision="1",
        preconditions=(),
        action_template_ids=(task.proposal.template_id,),
        observable_ids=("marker",),
        confirmation_rule="fixture",
        refutation_rule="fixture",
        inconclusive_rule="fixture",
    )
    for expected in ("fixture marker", "different text"):
        observable = ValidationObservable(
            observable_id="marker",
            description="Fixture marker",
            evidence_kind="response_body",
            expected=expected,
        )
        registration = inspection.model_copy(
            update={
                "labs": (
                    lab.model_copy(
                        update={
                            "validation_procedures": (procedure,),
                            "observables": (observable,),
                        }
                    ),
                )
            }
        )
        assert matches_registered_observable(
            terminal,
            registration,
            store,
            procedure_id="fixture",
            observable_id="marker",
            evidence_id="e-1",
        ) == (expected == "fixture marker")
    assert task.assessment is not None
    proposal = task.assessment.model_copy(
        update={
            "observation_spans": (EvidenceReference(evidence_id="e-1", start=0, end=7),),
        }
    )
    other_task = task.model_copy(update={"task_id": "other"})
    with pytest.raises(ValueError, match="unrelated"):
        observations_for(terminal, other_task, proposal, store)
