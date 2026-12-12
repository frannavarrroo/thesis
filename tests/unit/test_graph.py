"""AR-01 execution acceptance with scripted offline adapters."""

import asyncio
import hashlib
import json
import stat
from datetime import UTC, datetime
from pathlib import Path

import pytest
from pydantic import JsonValue, ValidationError

from ctf_harness.cli import main
from ctf_harness.config import inspect_configuration
from ctf_harness.contracts.enums import Phase, RunStatus, TaskStatus, TerminationReason, Worker
from ctf_harness.contracts.evidence import EvidenceMetadata, EvidenceReference, ExecutionEvent
from ctf_harness.contracts.findings import Finding, FindingStatusChange, Observation
from ctf_harness.contracts.run import RunInputs, RunState, initial_state, validate_transition
from ctf_harness.contracts.session import SessionContextSnapshot
from ctf_harness.contracts.tasks import PlanTask, TaskProposal, ToolResult
from ctf_harness.graph import GraphRunExecutor, _commit
from ctf_harness.ports import ModelRequest, ModelResponse, ToolCapturePort, ToolExecution
from ctf_harness.prompts import PLANNER_SYSTEM_PROMPT
from ctf_harness.sessions import empty_session_context
from ctf_harness.streaming import RunStreamEvent
from ctf_harness.testing.scripted_model import ScriptedModel
from ctf_harness.testing.scripted_tool import ScriptedTool


def fresh(
    deployment_file: Path,
    maximum: int = 30,
    input_tokens: int | None = None,
    planner_reasoning_effort: str = "medium",
    worker_reasoning_effort: str = "none",
) -> RunState:
    inspection = inspect_configuration(deployment_file)
    model = inspection.configuration.model.model_copy(
        update={
            "planner_reasoning_effort": planner_reasoning_effort,
            "worker_reasoning_effort": worker_reasoning_effort,
        }
    )
    deployment = inspection.configuration.model_copy(update={"model": model})
    inspection = inspection.model_copy(update={"configuration": deployment})
    if input_tokens is not None:
        limits = inspection.configuration.limits.model_copy(
            update={"model_input_tokens": input_tokens}
        )
        deployment = inspection.configuration.model_copy(update={"limits": limits})
        inspection = inspection.model_copy(update={"configuration": deployment})
    return initial_state(
        "run-1",
        RunInputs(
            target_url="http://example.invalid:8080", max_iterations=maximum, flag_regex="FLAG"
        ),
        inspection,
    )


def test_planner_reasoning_effort_configuration_does_not_affect_workers(
    deployment_file: Path,
) -> None:
    executor, planner, http, _, _ = executor_for(
        [response(proposal().model_dump_json()), exhausted()],
        [preparation(1), interpretation(1)],
        tools=[result(1)],
    )
    state = asyncio.run(executor.run(fresh(deployment_file, planner_reasoning_effort="high")))
    assert state.termination_reason == TerminationReason.TASK_EXHAUSTED
    assert all(call.reasoning_effort == "high" for call in planner.calls)
    assert all(call.reasoning_effort is None for call in http.calls)


def test_worker_reasoning_effort_configuration_affects_workers_only(
    deployment_file: Path,
) -> None:
    executor, planner, http, _, _ = executor_for(
        [response(proposal().model_dump_json()), exhausted()],
        [preparation(1), interpretation(1)],
        tools=[result(1)],
    )
    state = asyncio.run(
        executor.run(
            fresh(
                deployment_file,
                planner_reasoning_effort="high",
                worker_reasoning_effort="low",
            )
        )
    )
    assert state.termination_reason == TerminationReason.TASK_EXHAUSTED
    assert all(call.reasoning_effort == "high" for call in planner.calls)
    assert all(call.reasoning_effort == "low" for call in http.calls)


def test_none_reasoning_effort_omits_planner_and_worker_requests(
    deployment_file: Path,
) -> None:
    executor, planner, http, _, _ = executor_for(
        [response(proposal().model_dump_json()), exhausted()],
        [preparation(1), interpretation(1)],
        tools=[result(1)],
    )
    state = asyncio.run(
        executor.run(
            fresh(
                deployment_file,
                planner_reasoning_effort="none",
                worker_reasoning_effort="none",
            )
        )
    )
    assert state.termination_reason == TerminationReason.TASK_EXHAUSTED
    assert all(call.reasoning_effort is None for call in planner.calls)
    assert all(call.reasoning_effort is None for call in http.calls)


def proposal(worker: Worker = Worker.HTTP, phase: Phase = Phase.RECONNAISSANCE) -> PlanTask:
    return PlanTask(
        kind="task",
        reasoning="CURRENT STATE: the synthetic target is ready for one reviewed read.",
        phase=phase,
        transition_reason="synthetic phase choice",
        objective="synthetic experiment",
        task=TaskProposal(
            worker=worker,
            vulnerability_class="reconnaissance",
            template_id="synthetic",
            template_revision="1",
            inputs={"path": "/"},
            evidence_dependencies=(),
        ),
    )


def response(content: str) -> ModelResponse:
    return ModelResponse(content=content, model_id="scripted-v1", usage={})


def exhausted() -> ModelResponse:
    return response(
        '{"kind":"task_exhausted","reasoning":"No productive enabled template remains.",'
        '"reason":"script complete"}'
    )


def preparation(
    index: int, worker: Worker = Worker.HTTP, *, action_index: int | None = None
) -> ModelResponse:
    action_index = index if action_index is None else action_index
    tool: dict[str, JsonValue] = (
        {
            "kind": "http",
            "method": "GET",
            "url": f"http://example.invalid:8080/?task={action_index}",
            "headers": {},
        }
        if worker == Worker.HTTP
        else {"kind": "browser", "steps": [{"operation": "capture_text"}]}
    )
    return response(json.dumps({"task_id": f"task-{index}", "tool": tool}))


def interpretation(index: int, explanation: str = "offline only") -> ModelResponse:
    return response(
        json.dumps(
            {
                "task_id": f"task-{index}",
                "assessment": "inconclusive",
                "evidence_basis": "no_change",
                "evidence_ids": [],
                "explanation": explanation,
            }
        )
    )


def result(index: int) -> ToolResult:
    return ToolResult(
        task_id=f"task-{index}", invocation_id=f"invocation-{4 * index - 1}", evidence_ids=()
    )


def executor_for(
    plans: list[ModelResponse],
    http: list[ModelResponse] | None = None,
    browser: list[ModelResponse] | None = None,
    tools: list[ToolResult] | None = None,
) -> tuple[GraphRunExecutor, ScriptedModel, ScriptedModel, ScriptedModel, ScriptedTool]:
    planner = ScriptedModel(plans)
    http_worker, browser_worker = ScriptedModel(http or []), ScriptedModel(browser or [])
    tool = ScriptedTool(tools or [])
    executor = GraphRunExecutor(
        planner=planner, http_worker=http_worker, browser_worker=browser_worker, tool=tool
    )
    return executor, planner, http_worker, browser_worker, tool


def assert_terminal(state: RunState, reason: TerminationReason) -> None:
    assert state.status == RunStatus.FINISHED
    assert state.termination_reason == reason
    assert state.active_task_id is None
    assert all(
        task.status
        in {TaskStatus.COMPLETED, TaskStatus.FAILED, TaskStatus.REJECTED, TaskStatus.INTERRUPTED}
        for task in state.tasks
    )
    assert sum(event.kind == "report" for event in state.execution_events) == 1
    assert sum(event.kind == "termination" for event in state.execution_events) == 1
    assert (
        sum(event.kind == "invocation_start" for event in state.execution_events)
        == state.iterations_used
    )
    assert RunState.model_validate_json(state.model_dump_json()) == state


def trace(state: RunState) -> list[str]:
    return [
        str(event.details["node"]) if event.kind == "invocation_start" else event.kind
        for event in state.execution_events
        if event.kind in {"guard", "invocation_start", "report", "termination"}
    ]


@pytest.mark.parametrize("worker", [Worker.HTTP, Worker.BROWSER])
def test_full_cycle_trace(worker: Worker, deployment_file: Path) -> None:
    responses = [preparation(1, worker), interpretation(1)]
    executor, planner, http, browser, tool = executor_for(
        [response(proposal(worker).model_dump_json()), exhausted()],
        http=responses if worker == Worker.HTTP else [],
        browser=responses if worker == Worker.BROWSER else [],
        tools=[result(1)],
    )
    state = asyncio.run(executor.run(fresh(deployment_file)))
    assert_terminal(state, TerminationReason.TASK_EXHAUSTED)
    assert trace(state) == [
        "guard",
        "planner",
        "guard",
        "worker_prepare",
        "guard",
        "tool",
        "guard",
        "worker_interpret",
        "guard",
        "planner",
        "guard",
        "report",
        "termination",
    ]
    assert state.tasks[0].status == TaskStatus.COMPLETED
    assert state.tasks[0].creation_iteration == 1
    assert state.tasks[0].tool_result == result(1)
    assert state.last_worker_result == state.tasks[0].assessment
    assert state.tasks[0].context_fingerprint is not None
    assert state.tasks[0].action_fingerprint is not None
    assert state.tasks[0].context_version == state.context_version >= 1
    assert "reasoning" not in state.tasks[0].model_dump()
    assert any(event.kind == "action_fingerprinted" for event in state.execution_events)
    assert len(http.calls) == (2 if worker == Worker.HTTP else 0)
    assert len(browser.calls) == (2 if worker == Worker.BROWSER else 0)
    assert len(planner.calls) == 2
    assert all(call.reasoning_effort == "medium" for call in planner.calls)
    assert len(tool.calls) == tool.close_calls == 1
    assert tool.calls[0].specification.kind == ("http" if worker == Worker.HTTP else "browser")
    assigned = http if worker == Worker.HTTP else browser
    assert all(call.reasoning_effort is None for call in assigned.calls)
    prepare_data = json.loads(assigned.calls[0].messages[-1].content)
    interpret_data = json.loads(assigned.calls[1].messages[-1].content)
    assert prepare_data["untrusted_data"]["stage"] == "worker_prepare"
    assert "tool_result" not in prepare_data["untrusted_data"]
    assert interpret_data["untrusted_data"]["stage"] == "worker_interpret"
    assert interpret_data["untrusted_data"]["tool_result"]["invocation_id"] == "invocation-3"
    planner_request = planner.calls[-1]
    assert planner_request.messages[0].content == PLANNER_SYSTEM_PROMPT
    planner_payload = json.loads(planner_request.messages[-1].content)
    assert planner_payload["untrusted_data"]["last_worker_result"]["task_id"] == "task-1"
    assert len(planner_payload["untrusted_data"]["planner_history"]["messages"]) == 2
    assert planner_payload["untrusted_data"]["planner_history"]["omitted"] == 1
    assert (
        "CURRENT STATE: the synthetic target"
        in (planner_payload["untrusted_data"]["planner_history"]["messages"][1]["content"])
    )


def test_debug_stream_emits_node_and_model_events(deployment_file: Path) -> None:
    executor, _, _, _, _ = executor_for([exhausted()])
    events: list[RunStreamEvent] = []
    state = asyncio.run(executor.run(fresh(deployment_file), event_sink=events.append))
    assert state.termination_reason == TerminationReason.TASK_EXHAUSTED
    assert [event.sequence for event in events] == list(range(1, len(events) + 1))
    assert [(event.node, event.event_type) for event in events] == [
        ("guard", "node_start"),
        ("guard", "node_end"),
        ("route", "route"),
        ("planner", "node_start"),
        ("planner", "model_request"),
        ("planner", "model_response"),
        ("planner", "node_end"),
        ("guard", "node_start"),
        ("guard", "node_end"),
        ("route", "route"),
        ("report", "node_start"),
        ("report", "node_end"),
    ]
    request = next(event for event in events if event.event_type == "model_request")
    assert request.payload["schema_id"] == "PlannerDecision"
    assert request.payload["reasoning_effort"] == "medium"
    messages = request.payload["messages"]
    assert isinstance(messages, list) and len(messages) == 2
    response = next(event for event in events if event.event_type == "model_response")
    assert response.payload["content"] == (
        '{"kind":"task_exhausted","reasoning":"No productive enabled template remains.",'
        '"reason":"script complete"}'
    )
    planner_start = next(
        event for event in events if event.node == "planner" and event.event_type == "node_start"
    )
    assert "active_task" in planner_start.payload
    assert "config" not in planner_start.payload


def test_debug_stream_sink_failure_does_not_change_run(deployment_file: Path) -> None:
    executor, _, _, _, _ = executor_for([exhausted()])

    def fail(_: RunStreamEvent) -> None:
        raise RuntimeError("PRIVATE")

    state = asyncio.run(executor.run(fresh(deployment_file), event_sink=fail))
    assert state.termination_reason == TerminationReason.TASK_EXHAUSTED


def test_debug_stream_exposes_tool_inputs_and_outputs(deployment_file: Path) -> None:
    executor, _, _, _, _ = executor_for(
        [response(proposal().model_dump_json()), exhausted()],
        [preparation(1), interpretation(1)],
        tools=[result(1)],
    )
    events: list[RunStreamEvent] = []
    state = asyncio.run(executor.run(fresh(deployment_file), event_sink=events.append))
    assert state.termination_reason == TerminationReason.TASK_EXHAUSTED
    tool_start = next(
        event for event in events if event.node == "tool" and event.event_type == "node_start"
    )
    started_task = tool_start.payload["active_task"]
    assert isinstance(started_task, dict)
    specification = started_task["tool_specification"]
    assert isinstance(specification, dict)
    assert specification["kind"] == "http"
    tool_end = next(
        event for event in events if event.node == "tool" and event.event_type == "node_end"
    )
    finished_task = tool_end.payload["active_task"]
    assert isinstance(finished_task, dict)
    result_value = finished_task["tool_result"]
    assert isinstance(result_value, dict)
    assert result_value["invocation_id"] == "invocation-3"
    worker_request = next(
        event
        for event in events
        if event.node == "worker_interpret" and event.event_type == "model_request"
    )
    worker_messages = worker_request.payload["messages"]
    assert isinstance(worker_messages, list) and len(worker_messages) == 2


def test_alternating_workers_and_revisited_phases(deployment_file: Path) -> None:
    workers = [Worker.HTTP, Worker.BROWSER, Worker.HTTP]
    phases = [Phase.EXPLOITATION, Phase.VULNERABILITY_ANALYSIS, Phase.RECONNAISSANCE]
    plans = [
        response(proposal(worker, phase).model_dump_json())
        for worker, phase in zip(workers, phases, strict=True)
    ]
    executor, _, http, browser, tool = executor_for(
        [*plans, exhausted()],
        http=[preparation(1), interpretation(1), preparation(3), interpretation(3)],
        browser=[preparation(2, Worker.BROWSER), interpretation(2)],
        tools=[result(index) for index in range(1, 4)],
    )
    state = asyncio.run(executor.run(fresh(deployment_file)))
    assert_terminal(state, TerminationReason.TASK_EXHAUSTED)
    assert [task.phase for task in state.tasks] == phases
    assert [task.task_id for task in state.tasks] == ["task-1", "task-2", "task-3"]
    assert len(http.calls) == 4 and len(browser.calls) == 2
    assert len(tool.calls) == 3 and tool.close_calls == 1
    assert state.iterations_used == 13
    assert state.phase == Phase.RECONNAISSANCE
    assert all(
        event.details["reason"] == "synthetic phase choice"
        for event in state.execution_events
        if event.kind == "phase_transition"
    )


def test_immediate_exhaustion(deployment_file: Path) -> None:
    executor, _, http, browser, tool = executor_for([exhausted()])
    state = asyncio.run(executor.run(fresh(deployment_file)))
    assert_terminal(state, TerminationReason.TASK_EXHAUSTED)
    assert trace(state) == ["guard", "planner", "guard", "report", "termination"]
    assert not state.tasks and not http.calls and not browser.calls and not tool.calls
    assert tool.close_calls == 1
    assert not (deployment_file.parent.parent / "artifacts").exists()


@pytest.mark.parametrize(
    "output",
    [
        "not json",
        "[]",
        '[{"kind":"task"},{"kind":"task"}]',
        '{"kind":"route","next":"tool"}',
        '{"kind":"task_exhausted","reason":"done","goto":"worker_prepare"}',
        '{"kind":"task_exhausted","reason":"done","tasks":[]}',
    ],
)
def test_illegal_planner_outputs(output: str, deployment_file: Path) -> None:
    executor, planner, http, browser, tool = executor_for([response(output), exhausted()])
    state = asyncio.run(executor.run(fresh(deployment_file)))
    assert_terminal(state, TerminationReason.INVALID_OUTPUT)
    assert len(planner.calls) == 1
    assert not http.calls and not browser.calls and not tool.calls
    assert not state.tasks
    assert tool.close_calls == 1


def test_unsupported_worker_and_simultaneous_tasks(deployment_file: Path) -> None:
    valid = proposal().model_dump(mode="json")
    bad_worker = json.loads(json.dumps(valid))
    bad_worker["task"]["worker"] = ["HTTPWorker", "BrowserWorker"]
    unsupported = json.loads(json.dumps(valid))
    unsupported["task"]["vulnerability_class"] = "unsupported"
    simultaneous = {**valid, "tasks": [valid["task"], valid["task"]]}
    for bad in [bad_worker, unsupported, simultaneous, {**valid, "next": "tool"}]:
        executor, _, http, browser, tool = executor_for([response(json.dumps(bad))])
        state = asyncio.run(executor.run(fresh(deployment_file)))
        assert_terminal(state, TerminationReason.INVALID_OUTPUT)
        assert not http.calls and not browser.calls and not tool.calls


def test_planner_rejects_worker_incompatible_with_template() -> None:
    inspection = inspect_configuration(Path("config/deployment.live.example.toml"))
    state = initial_state(
        "incompatible-worker",
        RunInputs(
            target_url="http://172.30.2.10/level1.php",
            max_iterations=5,
            flag_regex="FLAG",
        ),
        inspection,
    )
    incompatible = proposal(Worker.BROWSER)
    task = incompatible.task.model_copy(update={"template_id": "lab2-level1"})
    incompatible = incompatible.model_copy(update={"task": task})
    executor, planner, http, browser, tool = executor_for(
        [response(incompatible.model_dump_json()), exhausted()]
    )
    finished = asyncio.run(executor.run(state))
    assert_terminal(finished, TerminationReason.INVALID_OUTPUT)
    assert len(planner.calls) == 1
    assert not http.calls and not browser.calls and not tool.calls


def test_uncertified_vulnerability_class_is_rejected(deployment_file: Path) -> None:
    unsupported = proposal().model_dump(mode="json")
    task_value = unsupported["task"]
    assert isinstance(task_value, dict)
    task_value["vulnerability_class"] = "ssrf"
    executor, planner, http, browser, tool = executor_for([response(json.dumps(unsupported))])
    state = asyncio.run(executor.run(fresh(deployment_file)))
    assert_terminal(state, TerminationReason.INVALID_OUTPUT)
    assert len(planner.calls) == 1
    assert not http.calls and not browser.calls and not tool.calls


def test_lab_accepts_sqli_and_ssrf_hypotheses_on_the_same_probe_template() -> None:
    inspection = inspect_configuration(Path("config/deployment.live.example.toml"))
    state = initial_state(
        "cross-class-probes",
        RunInputs(
            target_url="http://172.30.2.10/level1.php",
            max_iterations=10,
            flag_regex="FLAG",
        ),
        inspection,
    )
    destination = "http://172.30.2.10/level1.php"
    plans = [
        response(
            json.dumps(
                {
                    "kind": "task",
                    "reasoning": "CURRENT STATE: test the SSRF hypothesis.",
                    "phase": "vulnerability_analysis",
                    "transition_reason": "test_ssrf_hypothesis",
                    "objective": "probe_reviewed_input",
                    "task": {
                        "worker": "HTTPWorker",
                        "vulnerability_class": "ssrf",
                        "template_id": "lab2-level1",
                        "template_revision": "1",
                        "inputs": {"q": destination},
                        "evidence_dependencies": [],
                        "retry_of": None,
                        "retry_reason": None,
                        "retry_evidence": [],
                    },
                }
            )
        ),
        response(
            json.dumps(
                {
                    "kind": "task",
                    "reasoning": "CURRENT STATE: test the SQLi hypothesis.",
                    "phase": "vulnerability_analysis",
                    "transition_reason": "test_sqli_hypothesis",
                    "objective": "probe_reviewed_input",
                    "task": {
                        "worker": "HTTPWorker",
                        "vulnerability_class": "sqli",
                        "template_id": "lab2-level1",
                        "template_revision": "1",
                        "inputs": {"q": "'"},
                        "evidence_dependencies": [],
                        "retry_of": None,
                        "retry_reason": None,
                        "retry_evidence": [],
                    },
                }
            )
        ),
        exhausted(),
    ]
    http = [
        response(
            json.dumps(
                {
                    "task_id": "task-1",
                    "tool": {
                        "kind": "http",
                        "method": "GET",
                        "url": "http://172.30.2.10/level1.php?q=http%3A%2F%2F172.30.2.10%2Flevel1.php",
                        "headers": {},
                        "body": None,
                    },
                }
            )
        ),
        interpretation(1),
        response(
            json.dumps(
                {
                    "task_id": "task-2",
                    "tool": {
                        "kind": "http",
                        "method": "GET",
                        "url": "http://172.30.2.10/level1.php?q=%27",
                        "headers": {},
                        "body": None,
                    },
                }
            )
        ),
        interpretation(2),
    ]
    executor, _, _, _, tool = executor_for(plans, http, tools=[result(1), result(2)])
    finished = asyncio.run(executor.run(state))
    assert finished.termination_reason == TerminationReason.TASK_EXHAUSTED
    assert [task.proposal.vulnerability_class.value for task in finished.tasks] == [
        "ssrf",
        "sqli",
    ]
    assert len(tool.calls) == 2


def test_ssrf_proposal_with_forbidden_destination_is_rejected_before_dispatch() -> None:
    inspection = inspect_configuration(Path("config/deployment.live.example.toml"))
    state = initial_state(
        "forbidden-ssrf-destination",
        RunInputs(
            target_url="http://172.30.2.10/level1.php",
            max_iterations=10,
            flag_regex="FLAG",
        ),
        inspection,
    )
    task = proposal().model_copy(
        update={
            "task": TaskProposal(
                worker=Worker.HTTP,
                vulnerability_class="ssrf",
                template_id="lab2-level1",
                template_revision="1",
                inputs={"q": "http://forbidden.invalid/"},
                evidence_dependencies=(),
            )
        }
    )
    executor, planner, http, browser, tool = executor_for([response(task.model_dump_json())])
    finished = asyncio.run(executor.run(state))
    assert finished.termination_reason == TerminationReason.INVALID_OUTPUT
    assert len(planner.calls) == 1
    assert not http.calls and not browser.calls and not tool.calls


@pytest.mark.parametrize("stage", ["prepare", "interpret", "tool_task", "tool_invocation"])
def test_mismatched_ids(stage: str, deployment_file: Path) -> None:
    prepare = preparation(9 if stage == "prepare" else 1)
    interpret = interpretation(9 if stage == "interpret" else 1)
    tool_result = result(1).model_copy(
        update={
            "task_id": "wrong" if stage == "tool_task" else "task-1",
            "invocation_id": "wrong" if stage == "tool_invocation" else "invocation-3",
        }
    )
    executor, _, http, _, tool = executor_for(
        [response(proposal().model_dump_json()), exhausted()],
        [prepare, interpret],
        tools=[tool_result],
    )
    state = asyncio.run(executor.run(fresh(deployment_file)))
    assert_terminal(state, TerminationReason.INVALID_OUTPUT)
    assert state.tasks[0].status == (
        TaskStatus.INTERRUPTED if stage in {"tool_task", "tool_invocation"} else TaskStatus.REJECTED
    )
    assert len(tool.calls) == (0 if stage == "prepare" else 1)
    assert len(http.calls) == (2 if stage == "interpret" else 1)


def test_wrong_tool_kind_does_not_dispatch(deployment_file: Path) -> None:
    executor, _, _, browser, tool = executor_for(
        [response(proposal().model_dump_json())], [preparation(1, Worker.BROWSER)]
    )
    state = asyncio.run(executor.run(fresh(deployment_file)))
    assert_terminal(state, TerminationReason.INVALID_OUTPUT)
    assert not tool.calls and not browser.calls


@pytest.mark.parametrize("maximum", range(1, 9))
def test_iteration_limits_close_active_task(maximum: int, deployment_file: Path) -> None:
    executor, _, _, _, tool = executor_for(
        [response(proposal().model_dump_json())] * 3,
        [preparation(1), interpretation(1), preparation(2), interpretation(2)],
        tools=[result(1), result(2)],
    )
    state = asyncio.run(executor.run(fresh(deployment_file, maximum)))
    assert_terminal(state, TerminationReason.ITERATION_LIMIT)
    assert state.iterations_used == maximum
    for task in state.tasks:
        assert task.status == (
            TaskStatus.COMPLETED
            if maximum >= task.creation_iteration + 3
            else TaskStatus.INTERRUPTED
        )
        if task.status == TaskStatus.INTERRUPTED:
            assert task.interruption_reason == "iteration_limit"
            assert task.assessment is None
    assert tool.close_calls == 1


@pytest.mark.parametrize("stage", ["planner", "prepare", "tool", "interpret"])
def test_adapter_failure_terminates_without_retry(stage: str, deployment_file: Path) -> None:
    # Empty scripts raise on exactly the chosen stage.
    executor, planner, http, _, tool = executor_for(
        [] if stage == "planner" else [response(proposal().model_dump_json())],
        []
        if stage == "prepare"
        else [preparation(1)]
        if stage == "interpret"
        else [preparation(1), interpretation(1)],
        tools=[] if stage == "tool" else [result(1)],
    )
    state = asyncio.run(executor.run(fresh(deployment_file)))
    assert_terminal(state, TerminationReason.FATAL_ERROR)
    assert len(planner.calls) == 1
    assert len(http.calls) == {"planner": 0, "prepare": 1, "tool": 1, "interpret": 2}[stage]
    assert tool.close_calls == 1
    if state.tasks:
        assert state.tasks[0].status == (
            TaskStatus.INTERRUPTED if stage == "tool" else TaskStatus.FAILED
        )


def test_tool_error_result_retained(deployment_file: Path) -> None:
    failure = result(1).model_copy(update={"error_code": "synthetic_failure"})
    executor, _, http, _, _ = executor_for(
        [response(proposal().model_dump_json())], [preparation(1)], tools=[failure]
    )
    state = asyncio.run(executor.run(fresh(deployment_file)))
    assert_terminal(state, TerminationReason.FATAL_ERROR)
    assert state.tasks[0].tool_result == failure
    assert len(http.calls) == 1


def test_duplicate_action_is_policy_denied_without_tool_dispatch(
    deployment_file: Path,
) -> None:
    duplicate = proposal()
    executor, planner, http, _, tool = executor_for(
        [response(duplicate.model_dump_json()), response(duplicate.model_dump_json())],
        [preparation(1), interpretation(1), preparation(2, action_index=1)],
        tools=[result(1)],
    )
    outcome = asyncio.run(executor.execute(fresh(deployment_file)))
    assert outcome.termination_reason == TerminationReason.POLICY_VIOLATION
    assert len(tool.calls) == 1
    assert len(http.calls) == 3
    assert outcome.tasks[1].status == TaskStatus.REJECTED
    assert outcome.policy_denials[0].details["reason"] == "duplicate_action"
    assert outcome.report is not None
    assert outcome.report.policy_denials[0].details["reason"] == "duplicate_action"
    assert len(planner.calls) == 2


def test_context_overflow_prevents_second_planner_model_call(deployment_file: Path) -> None:
    responses = [
        response(proposal().model_dump_json()),
        exhausted(),
    ]
    executor, planner, http, _, tool = executor_for(
        responses,
        [preparation(1), interpretation(1, explanation="X" * 5000)],
        tools=[result(1)],
    )
    outcome = asyncio.run(executor.execute(fresh(deployment_file, input_tokens=13000)))
    assert outcome.termination_reason == TerminationReason.FATAL_ERROR
    assert outcome.diagnostic_code == "context_overflow"
    assert outcome.iterations_used == 5
    assert len(planner.calls) == 1
    assert len(http.calls) == 2
    assert outcome.tasks[0].status == TaskStatus.COMPLETED
    assert len(tool.calls) == tool.close_calls == 1


def test_context_overflow_prevents_worker_prepare_model_call(
    deployment_file: Path,
) -> None:
    oversized = proposal().model_copy(update={"objective": "X" * 12000})
    executor, planner, http, _, tool = executor_for(
        [response(oversized.model_dump_json())],
        [preparation(1)],
    )
    outcome = asyncio.run(executor.execute(fresh(deployment_file, input_tokens=13000)))
    assert outcome.termination_reason == TerminationReason.FATAL_ERROR
    assert outcome.diagnostic_code == "context_overflow"
    assert outcome.iterations_used == 2
    assert len(planner.calls) == 1
    assert not http.calls
    assert outcome.tasks[0].status == TaskStatus.FAILED
    assert tool.close_calls == 1


def test_context_overflow_prevents_worker_interpret_model_call(
    deployment_file: Path,
) -> None:
    huge_preparation = response(
        json.dumps(
            {
                "task_id": "task-1",
                "tool": {
                    "kind": "http",
                    "method": "POST",
                    "url": "http://example.invalid:8080",
                    "headers": {},
                    "body": "X" * 5000,
                },
            }
        )
    )
    executor, planner, http, _, tool = executor_for(
        [response(proposal().model_dump_json())],
        [huge_preparation, interpretation(1)],
        tools=[result(1)],
    )
    outcome = asyncio.run(executor.execute(fresh(deployment_file, input_tokens=13000)))
    assert outcome.termination_reason == TerminationReason.FATAL_ERROR
    assert outcome.diagnostic_code == "context_overflow"
    assert outcome.iterations_used == 4
    assert len(planner.calls) == 1
    assert len(http.calls) == 1
    assert outcome.tasks[0].status == TaskStatus.FAILED
    assert len(tool.calls) == tool.close_calls == 1


def test_invalid_output_precedes_iteration_limit(deployment_file: Path) -> None:
    executor, _, _, _, _ = executor_for([response("invalid")])
    state = asyncio.run(executor.run(fresh(deployment_file, 1)))
    assert_terminal(state, TerminationReason.INVALID_OUTPUT)


def test_exhaustion_at_budget_selects_iteration_limit(deployment_file: Path) -> None:
    executor, _, _, _, _ = executor_for([exhausted()])
    state = asyncio.run(executor.run(fresh(deployment_file, 1)))
    assert_terminal(state, TerminationReason.ITERATION_LIMIT)


def test_nonfresh_state_rejected_before_adapters(deployment_file: Path) -> None:
    executor, planner, _, _, tool = executor_for([exhausted()])
    state = fresh(deployment_file).model_copy(update={"iterations_used": 1})
    with pytest.raises(ValueError, match="fresh initialized"):
        asyncio.run(executor.run(state))
    assert not planner.calls and not tool.calls and not tool.close_calls


def test_cli_injection_uses_graph(
    deployment_file: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("CTF_HARNESS_CONFIG", str(deployment_file))
    executor, _, _, _, tool = executor_for([exhausted()])
    assert (
        main(
            [
                "run",
                "--target-url",
                "http://example.invalid:8080",
                "--max-iterations",
                "8",
                "--flag-regex",
                "FLAG",
            ],
            executor=executor,
        )
        == 0
    )
    captured = capsys.readouterr()
    assert "PLANNER · iteration 1 · task_exhausted" in captured.out
    outcome = json.loads(captured.err)
    assert outcome["execution_mode"] == "mock"
    assert outcome["termination_reason"] == "task_exhausted"
    assert outcome["iterations_used"] == 1
    assert outcome["report"]["schema_version"] == "2"
    assert outcome["report"]["run_id"] == outcome["run_id"]
    assert tool.close_calls == 1


class Probe:
    def __init__(self) -> None:
        self.active = 0
        self.maximum = 0

    async def enter(self) -> None:
        self.active += 1
        self.maximum = max(self.maximum, self.active)
        await asyncio.sleep(0)

    def leave(self) -> None:
        self.active -= 1


class ProbedModel(ScriptedModel):
    def __init__(self, responses: list[ModelResponse], probe: Probe) -> None:
        super().__init__(responses)
        self.probe = probe

    async def invoke(self, request: ModelRequest) -> ModelResponse:
        await self.probe.enter()
        try:
            return await super().invoke(request)
        finally:
            self.probe.leave()


class ProbedTool(ScriptedTool):
    def __init__(self, responses: list[ToolResult], probe: Probe) -> None:
        super().__init__(responses)
        self.probe = probe

    async def execute(self, execution: ToolExecution, *, capture: ToolCapturePort) -> ToolResult:
        await self.probe.enter()
        try:
            # A hostile adapter can edit its input dictionary, never controller state.
            if execution.specification.kind == "http":
                execution.specification.headers["injected"] = "PRIVATE"
            return await super().execute(execution, capture=capture)
        finally:
            self.probe.leave()


def test_no_overlapping_adapters_and_input_mutation_isolated(deployment_file: Path) -> None:
    probe = Probe()
    tool = ProbedTool([result(1)], probe)
    executor = GraphRunExecutor(
        planner=ProbedModel([response(proposal().model_dump_json()), exhausted()], probe),
        http_worker=ProbedModel([preparation(1), interpretation(1)], probe),
        browser_worker=ProbedModel([], probe),
        tool=tool,
    )
    state = asyncio.run(executor.run(fresh(deployment_file)))
    assert_terminal(state, TerminationReason.TASK_EXHAUSTED)
    assert probe.maximum == 1 and probe.active == 0
    specification = state.tasks[0].tool_specification
    assert specification is not None and specification.kind == "http"
    assert specification.headers == {}
    assert tool.close_calls == 1


@pytest.mark.parametrize("stage", ["worker_prepare", "worker_interpret"])
def test_workers_cannot_route_or_dispatch(stage: str, deployment_file: Path) -> None:
    original = preparation(1) if stage == "worker_prepare" else interpretation(1)
    payload = json.loads(original.content)
    payload["goto"] = "BrowserWorker"
    payload["task"] = proposal(Worker.BROWSER).model_dump(mode="json")
    responses = [response(json.dumps(payload))]
    if stage == "worker_interpret":
        responses.insert(0, preparation(1))
    executor, planner, _, browser, tool = executor_for(
        [response(proposal().model_dump_json())], responses, tools=[result(1)]
    )
    state = asyncio.run(executor.run(fresh(deployment_file)))
    assert_terminal(state, TerminationReason.INVALID_OUTPUT)
    assert len(planner.calls) == 1
    assert not browser.calls
    assert len(tool.calls) == (1 if stage == "worker_interpret" else 0)


class ClosingFailureTool(ScriptedTool):
    async def close(self) -> None:
        await super().close()
        raise RuntimeError("PRIVATE")


class ChangingSessionTool(ScriptedTool):
    def __init__(self) -> None:
        super().__init__([])
        self.snapshots = 0

    def session_context(self, session_context_id: str) -> SessionContextSnapshot:
        self.snapshots += 1
        if self.snapshots == 1:
            return empty_session_context(session_context_id)
        return SessionContextSnapshot(
            session_context_id=session_context_id,
            version=1,
            digest="2" * 64,
        )


def test_changed_session_context_blocks_dispatch(deployment_file: Path) -> None:
    tool = ChangingSessionTool()
    executor = GraphRunExecutor(
        planner=ScriptedModel([response(proposal().model_dump_json())]),
        http_worker=ScriptedModel([preparation(1)]),
        browser_worker=ScriptedModel([]),
        tool=tool,
    )
    outcome = asyncio.run(executor.execute(fresh(deployment_file)))
    assert outcome.termination_reason == TerminationReason.FATAL_ERROR
    assert outcome.diagnostic_code == "context_changed_before_dispatch"
    assert tool.snapshots == 2
    assert tool.calls == ()
    assert outcome.tasks[0].status == TaskStatus.FAILED


def test_cleanup_failure_is_not_success_and_is_not_retried(
    deployment_file: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("CTF_HARNESS_CONFIG", str(deployment_file))
    tool = ClosingFailureTool([])
    executor = GraphRunExecutor(
        planner=ScriptedModel([exhausted()]),
        http_worker=ScriptedModel([]),
        browser_worker=ScriptedModel([]),
        tool=tool,
    )
    assert (
        main(
            [
                "run",
                "--target-url",
                "http://example.invalid:8080",
                "--max-iterations",
                "8",
                "--flag-regex",
                "FLAG",
            ],
            executor=executor,
        )
        == 1
    )
    captured = capsys.readouterr()
    assert "executor_failed" in captured.err and "PRIVATE" not in captured.err
    assert "PLANNER · iteration 1 · task_exhausted" in captured.out
    assert "PRIVATE" not in captured.out
    assert tool.close_calls == 1


class WaitingModel:
    def __init__(self) -> None:
        self.started = asyncio.Event()
        self.release = asyncio.Event()

    async def invoke(self, request: ModelRequest) -> ModelResponse:
        self.started.set()
        await self.release.wait()
        return exhausted()


def test_concurrent_use_rejected_and_cancellation_closes_tool(deployment_file: Path) -> None:
    async def exercise() -> None:
        planner = WaitingModel()
        tool = ScriptedTool([])
        executor = GraphRunExecutor(
            planner=planner,
            http_worker=ScriptedModel([]),
            browser_worker=ScriptedModel([]),
            tool=tool,
        )
        running = asyncio.create_task(executor.run(fresh(deployment_file)))
        try:
            await asyncio.wait_for(planner.started.wait(), timeout=2)
            with pytest.raises(ValueError, match="already running"):
                await executor.run(fresh(deployment_file))
            assert tool.close_calls == 0
        finally:
            running.cancel()
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(running, timeout=2)
        assert tool.close_calls == 1

    asyncio.run(exercise())


@pytest.mark.parametrize(
    ("stage", "case"),
    [
        ("planner", "malformed"),
        ("planner", "duplicate"),
        ("planner", "evidence"),
        ("planner", "retry"),
        ("planner", "protected"),
        ("prepare", "protected"),
        ("prepare", "enum"),
        ("interpret", "evidence"),
        ("interpret", "protected"),
    ],
)
def test_rejected_model_response_artifact(deployment_file: Path, stage: str, case: str) -> None:
    plan_output = proposal().model_dump_json()
    prepare_output = preparation(1).content
    interpret_output = interpretation(1).content
    output = {"planner": plan_output, "prepare": prepare_output, "interpret": interpret_output}[
        stage
    ]
    parsed = json.loads(output)
    if case == "malformed":
        output = "{"
    elif case == "duplicate":
        output = '{"kind":"task_exhausted","kind":"task_exhausted","reason":"duplicate"}'
    else:
        if case == "protected":
            parsed["iterations_used"] = 900
        elif case == "enum":
            parsed["tool"]["method"] = "UNKNOWN"
        elif case == "retry":
            parsed["task"].update(retry_of="invented", retry_reason="fixture")
        elif stage == "planner":
            parsed["task"]["evidence_dependencies"] = ["invented"]
        else:
            parsed["evidence_ids"] = ["invented"]
        output = json.dumps(parsed)

    executor, planner, worker, _, tool = executor_for(
        [response(output if stage == "planner" else plan_output)],
        [
            response(output if stage == "prepare" else prepare_output),
            response(output if stage == "interpret" else interpret_output),
        ],
        tools=[result(1)],
    )
    outcome = asyncio.run(executor.execute(fresh(deployment_file)))
    assert outcome.termination_reason == TerminationReason.INVALID_OUTPUT
    assert outcome.iterations_used == {"planner": 1, "prepare": 2, "interpret": 4}[stage]
    assert len(planner.calls) == 1
    assert len(worker.calls) == {"planner": 0, "prepare": 1, "interpret": 2}[stage]
    assert len(tool.calls) == int(stage == "interpret")
    if stage != "planner":
        assert outcome.tasks[0].assessment is None
    if stage == "interpret":
        assert outcome.tasks[0].tool_result == result(1)
    (artifact,) = outcome.rejected_outputs
    path = deployment_file.parent.parent / "artifacts" / artifact.relative_path
    content = path.read_bytes()
    assert content == output.encode()
    assert artifact.sha256 == hashlib.sha256(content).hexdigest()
    assert artifact.byte_count == len(content)
    assert artifact.invocation_id == f"invocation-{outcome.iterations_used}"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert not outcome.evidence_index


def test_rejection_storage_failure_is_sanitized(deployment_file: Path) -> None:
    (deployment_file.parent.parent / "artifacts").write_text("occupied")
    executor, planner, _, _, tool = executor_for([response("PRIVATE RESPONSE")])
    outcome = asyncio.run(executor.execute(fresh(deployment_file)))
    assert outcome.termination_reason == TerminationReason.INVALID_OUTPUT
    assert outcome.diagnostic_code == "rejected_output_storage_failed"
    assert not outcome.rejected_outputs
    assert "PRIVATE" not in outcome.model_dump_json()
    assert len(planner.calls) == 1 and not tool.calls


def test_valid_response_creates_no_rejection_artifacts(deployment_file: Path) -> None:
    executor, *_ = executor_for(
        [
            response(
                '{"kind":"task_exhausted","reasoning":"The fixture is complete.",'
                '"reason":"fixture"}'
            )
        ]
    )
    outcome = asyncio.run(executor.execute(fresh(deployment_file)))
    assert outcome.termination_reason == TerminationReason.TASK_EXHAUSTED
    assert not outcome.rejected_outputs
    assert not (deployment_file.parent.parent / "artifacts").exists()


def test_missing_planner_reasoning_is_invalid_before_dispatch(deployment_file: Path) -> None:
    missing = proposal().model_dump(mode="json")
    missing.pop("reasoning")
    executor, _, http, browser, tool = executor_for([response(json.dumps(missing)), exhausted()])
    state = asyncio.run(executor.run(fresh(deployment_file)))
    assert_terminal(state, TerminationReason.INVALID_OUTPUT)
    assert not state.tasks
    assert not http.calls and not browser.calls and not tool.calls


def planned_snapshot(deployment_file: Path) -> dict[str, JsonValue]:
    state = fresh(deployment_file).model_dump(mode="json")
    plan = proposal()
    state.update(
        iterations_used=1,
        active_task_id="task-1",
        tasks=[
            {
                "task_id": "task-1",
                "creation_iteration": 1,
                "phase": plan.phase.value,
                "objective": plan.objective,
                "proposal": plan.task.model_dump(mode="json"),
            }
        ],
    )
    return state


@pytest.mark.parametrize("case", ["dangling", "multiple", "unfinished", "request_counter"])
def test_invalid_serialized_snapshot(deployment_file: Path, case: str) -> None:
    data = planned_snapshot(deployment_file)
    if case == "dangling":
        data["active_task_id"] = "missing"
    elif case == "multiple":
        tasks = data["tasks"]
        assert isinstance(tasks, list) and isinstance(tasks[0], dict)
        tasks.append({**tasks[0], "task_id": "task-2"})
    elif case == "unfinished":
        data.update(status="finished", termination_reason="fatal_error")
    else:
        data["requests_started"] = 1
    with pytest.raises(ValidationError):
        RunState.model_validate_json(json.dumps(data))


@pytest.mark.parametrize("case", ["counter", "skip", "identity"])
def test_illegal_controller_transition(deployment_file: Path, case: str) -> None:
    data = planned_snapshot(deployment_file)
    before = RunState.model_validate(data)
    if case == "counter":
        data["iterations_used"] = 0
    elif case == "identity":
        data["run_id"] = "different"
    else:
        tasks = data["tasks"]
        assert isinstance(tasks, list) and isinstance(tasks[0], dict)
        data.update(context_version=1, context_fingerprint="0" * 64)
        tasks[0].update(
            status="executing",
            tool_specification=json.loads(preparation(1).content)["tool"],
            context_fingerprint="0" * 64,
            action_fingerprint="0" * 64,
            action_identity_fingerprint="0" * 64,
            context_version=1,
        )
    after = RunState.model_validate(data)
    with pytest.raises(ValueError):
        validate_transition(before, after)


def test_canonical_fingerprints_commit_once_at_preparation(deployment_file: Path) -> None:
    data = planned_snapshot(deployment_file)
    before = RunState.model_validate(data)
    data.update(context_version=1, context_fingerprint="1" * 64)
    tasks = data["tasks"]
    assert isinstance(tasks, list) and isinstance(tasks[0], dict)
    tasks[0].update(
        status="prepared",
        tool_specification=json.loads(preparation(1).content)["tool"],
        context_fingerprint="1" * 64,
        action_fingerprint="2" * 64,
        action_identity_fingerprint="4" * 64,
        context_version=1,
    )
    prepared = RunState.model_validate(data)
    validate_transition(before, prepared)
    tampered_data = prepared.model_dump()
    tampered_data["tasks"][0]["action_fingerprint"] = "3" * 64
    tampered = RunState.model_validate(tampered_data)
    with pytest.raises(ValueError, match="canonical fingerprints are immutable"):
        validate_transition(prepared, tampered)


def history_snapshot(deployment_file: Path) -> RunState:
    state = RunState.model_validate(planned_snapshot(deployment_file))
    now = datetime.now(UTC)
    event = ExecutionEvent(
        event_id="start",
        timestamp=now,
        iteration=1,
        kind="invocation_start",
        task_id="task-1",
        details={"invocation_id": "tool-1", "node": "tool"},
    )
    evidence = EvidenceMetadata(
        evidence_id="body",
        captured_at=now,
        task_id="task-1",
        invocation_id="tool-1",
        content_hash="0" * 64,
        artifact_location="fixture",
        kind="response_body",
        media_type="text/plain",
        encoding="utf-8",
        stored_bytes=4,
        truncated=False,
    )
    reference = EvidenceReference(evidence_id=evidence.evidence_id)
    observation = Observation(
        observation_id="first",
        statement="fixture output",
        evidence=(reference,),
        creation_iteration=1,
    )
    finding = Finding.model_validate(
        {
            "finding_id": "finding",
            "vulnerability_class": "known_vulnerable_component",
            "affected_endpoint": "/",
            "affected_parameter": None,
            "component_id": "fixture",
            "status": "suspected",
            "evidence": [reference],
            "validation_procedure_id": "fixture",
            "status_changes": [],
        }
    )
    return _commit(
        state,
        execution_events=(event, event.model_copy(update={"event_id": "end", "kind": "capture"})),
        evidence_index=(evidence, evidence.model_copy(update={"evidence_id": "also-body"})),
        observations=(observation, observation.model_copy(update={"observation_id": "second"})),
        findings=(finding,),
    )


@pytest.mark.parametrize("ledger", ["execution_events", "evidence_index", "observations"])
@pytest.mark.parametrize("edit", ["remove", "reorder", "replace"])
def test_committed_history_is_append_only(deployment_file: Path, ledger: str, edit: str) -> None:
    state = history_snapshot(deployment_file)
    before = state.model_dump_json()
    first, second = getattr(state, ledger)
    fields = {
        "execution_events": {"iteration": 0},
        "evidence_index": {"artifact_location": "rewritten"},
        "observations": {"statement": "rewritten"},
    }
    replacement = {
        "remove": (first,),
        "reorder": (second, first),
        "replace": (first.model_copy(update=fields[ledger]), second),
    }[edit]
    with pytest.raises(ValueError, match=f"{ledger} is append-only"):
        _commit(state, **{ledger: replacement})
    assert state.model_dump_json() == before


def test_successive_append_and_scalar_replacement(deployment_file: Path) -> None:
    original = history_snapshot(deployment_file)
    first, second = (
        original.execution_events[-1].model_copy(update={"event_id": key})
        for key in ("update-1", "update-2")
    )
    state = _commit(
        original,
        objective="first update",
        phase=Phase.VULNERABILITY_ANALYSIS,
        execution_events=(*original.execution_events, first),
    )
    final = _commit(
        state,
        objective="second update",
        phase=Phase.RECONNAISSANCE,
        execution_events=(*state.execution_events, second),
    )
    assert final.objective == "second update"
    assert final.phase == Phase.RECONNAISSANCE
    assert final.execution_events == (*original.execution_events, first, second)
    with pytest.raises(ValidationError, match="duplicate ledger ID"):
        _commit(final, execution_events=(*final.execution_events, second))


def test_finding_status_requires_preserved_history(deployment_file: Path) -> None:
    state = history_snapshot(deployment_file)
    (finding,) = state.findings
    change = FindingStatusChange.model_validate(
        {
            "status": "refuted",
            "iteration": 1,
            "evidence": finding.evidence,
            "reason": "fixture",
        }
    )
    updated = finding.model_copy(update={"status": change.status})
    with pytest.raises(ValueError, match="requires a history entry"):
        _commit(state, findings=(updated,))
    with pytest.raises(ValidationError, match="disagrees with history"):
        _commit(state, findings=(finding.model_copy(update={"status_changes": (change,)}),))
    final = _commit(state, findings=(updated.model_copy(update={"status_changes": (change,)}),))
    with pytest.raises(ValueError, match="history is append-only"):
        _commit(final, findings=(updated,))
    assert final.findings[0].status_changes == (change,)
