"""ST-04 prompt projection acceptance with captured offline messages."""

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from ctf_harness.config import inspect_configuration
from ctf_harness.contracts.enums import Phase, TaskStatus, Worker
from ctf_harness.contracts.evidence import (
    EvidenceMetadata,
    EvidenceReference,
    ExecutionEvent,
    MessageRecord,
)
from ctf_harness.contracts.findings import Observation
from ctf_harness.contracts.run import RunInputs, RunState, initial_state
from ctf_harness.contracts.tasks import (
    HTTPRequest,
    TaskProposal,
    TaskRecord,
    ToolResult,
    WorkerResult,
)
from ctf_harness.prompts import (
    PLANNER_PROMPT_REVISION,
    PLANNER_SYSTEM_PROMPT,
    build_planner_messages,
)


def fresh(deployment_file: Path) -> RunState:
    return initial_state(
        "run-1",
        RunInputs(
            target_url="http://example.invalid:8080",
            max_iterations=20,
            flag_regex="FLAG",
        ),
        inspect_configuration(deployment_file),
    )


def captured(state: RunState, invocation: str = "invocation-1") -> tuple[str, str, dict[str, Any]]:
    messages = build_planner_messages(state, invocation)
    assert messages[0].content == PLANNER_SYSTEM_PROMPT
    payload = json.loads(messages[1].content)
    assert isinstance(payload, dict)
    return messages[0].content, messages[1].content, payload


def event(event_id: str, invocation: str, node: str, task_id: str | None = None) -> ExecutionEvent:
    return ExecutionEvent(
        event_id=event_id,
        timestamp=datetime.now(UTC),
        kind="invocation_start",
        iteration=1,
        task_id=task_id,
        details={"invocation_id": invocation, "node": node},
    )


def role(index: int) -> Literal["system", "user", "assistant"]:
    roles: tuple[Literal["system", "user", "assistant"], ...] = (
        "system",
        "user",
        "assistant",
    )
    return roles[index % 3]


def history_state(state: RunState, planner_count: int) -> RunState:
    messages: list[MessageRecord] = []
    events: list[ExecutionEvent] = []
    for index in range(planner_count):
        invocation = f"planner-history-{index}"
        events.append(event(f"event-planner-{index}", invocation, "planner"))
        messages.append(
            MessageRecord(
                message_id=f"planner-message-{index}",
                role=role(index),
                content=f"PLANNER_HISTORY_{index}",
                channel="planner",
                node="planner",
                task_id=None,
                invocation_id=invocation,
            )
        )
    for index in range(3):
        invocation = f"worker-history-{index}"
        events.append(event(f"event-worker-{index}", invocation, "worker_prepare"))
        messages.append(
            MessageRecord(
                message_id=f"worker-message-{index}",
                role="assistant",
                content=f"WORKER_PRIVATE_{index}",
                channel="worker",
                node="worker_prepare",
                task_id=None,
                invocation_id=invocation,
            )
        )
    return RunState.model_validate(
        state.model_dump()
        | {
            "messages": tuple(messages),
            "execution_events": tuple(events),
        }
    )


def test_empty_history_contains_all_mandatory_fields(deployment_file: Path) -> None:
    system, _, payload = captured(fresh(deployment_file))
    assert "TARGET_PAGE_MARKER" not in system
    assert payload["prompt_revision"] == PLANNER_PROMPT_REVISION
    trusted = payload["trusted_context"]
    untrusted = payload["untrusted_data"]
    assert isinstance(trusted, dict) and isinstance(untrusted, dict)
    assert set(trusted) == {
        "scope",
        "policy",
        "limits",
        "counters",
        "phase",
        "objective",
    }
    assert set(untrusted) == {
        "active_task",
        "last_worker_result",
        "prior_actions",
        "memory",
        "planner_history",
    }
    assert trusted["scope"] == {
        "target_origin": "http://example.invalid:8080",
        "lab_id": "synthetic-example",
        "lab_revision": "1",
    }
    counters = trusted["counters"]
    assert isinstance(counters, dict)
    assert counters["iterations_used"] == 0
    assert counters["remaining_iterations"] == 20
    assert counters["requests_started"] == 0
    assert untrusted["active_task"] is None
    assert untrusted["last_worker_result"] is None
    assert untrusted["prior_actions"] == []
    assert untrusted["memory"] == {
        "observations": [],
        "hypotheses": [],
        "findings": [],
    }
    assert untrusted["planner_history"] == []


def test_short_history_preserves_planner_order_and_excludes_workers(
    deployment_file: Path,
) -> None:
    state = history_state(fresh(deployment_file), 3)
    _, content, payload = captured(state)
    history = payload["untrusted_data"]["planner_history"]
    assert isinstance(history, list)
    assert [item["message_id"] for item in history] == [
        "planner-message-0",
        "planner-message-1",
        "planner-message-2",
    ]
    assert [item["content"] for item in history] == [
        "PLANNER_HISTORY_0",
        "PLANNER_HISTORY_1",
        "PLANNER_HISTORY_2",
    ]
    assert "WORKER_PRIVATE" not in content


def test_long_history_keeps_only_last_six_planner_messages(deployment_file: Path) -> None:
    state = history_state(fresh(deployment_file), 11)
    _, content, payload = captured(state)
    history = payload["untrusted_data"]["planner_history"]
    assert isinstance(history, list)
    assert len(history) == 6
    assert [item["message_id"] for item in history] == [
        f"planner-message-{index}" for index in range(5, 11)
    ]
    assert "PLANNER_HISTORY_0" not in content
    assert "PLANNER_HISTORY_10" in content
    assert "WORKER_PRIVATE" not in content


def prior_task_state(deployment_file: Path) -> RunState:
    state = fresh(deployment_file)
    now = datetime.now(UTC)
    tool_invocation = "invocation-tool"
    chat_invocation = "invocation-chat"
    assessment = WorkerResult(
        task_id="task-1",
        assessment="inconclusive",
        evidence_ids=("evidence-1",),
        explanation="ASSESSMENT_MARKER",
    )
    task = TaskRecord(
        task_id="task-1",
        creation_iteration=1,
        phase=Phase.RECONNAISSANCE,
        objective="TASK_OBJECTIVE_MARKER",
        proposal=TaskProposal(
            worker=Worker.HTTP,
            vulnerability_class="reconnaissance",
            template_id="fixture-read",
            template_revision="1",
            inputs={"private": "TASK_INPUT_MARKER"},
            evidence_dependencies=(),
        ),
        context_fingerprint="0" * 64,
        action_fingerprint="1" * 64,
        status=TaskStatus.COMPLETED,
        tool_specification=HTTPRequest(
            kind="http",
            method="GET",
            url="http://example.invalid:8080/",
            headers={},
        ),
        tool_result=ToolResult(
            task_id="task-1",
            invocation_id=tool_invocation,
            evidence_ids=("evidence-1",),
        ),
        assessment=assessment,
    )
    evidence = EvidenceMetadata(
        evidence_id="evidence-1",
        captured_at=now,
        task_id="task-1",
        invocation_id=tool_invocation,
        content_hash="2" * 64,
        artifact_location="PRIVATE_ARTIFACT_MARKER",
        kind="response_body",
        media_type="text/plain",
        encoding="utf-8",
        stored_bytes=42,
        truncated=False,
    )
    observation = Observation(
        observation_id="observation-1",
        statement="TARGET_PAGE_MARKER",
        evidence=(EvidenceReference(evidence_id="evidence-1"),),
        creation_iteration=2,
    )
    message = MessageRecord(
        message_id="prior-chat",
        role="assistant",
        content="PRIOR_CHAT_MARKER",
        channel="planner",
        node="planner",
        task_id="task-1",
        invocation_id=chat_invocation,
    )
    return RunState.model_validate(
        state.model_dump()
        | {
            "iterations_used": 3,
            "tasks": (task,),
            "last_worker_result": assessment,
            "evidence_index": (evidence,),
            "observations": (observation,),
            "messages": (message,),
            "execution_events": (
                event("event-tool", tool_invocation, "tool", "task-1"),
                event("event-chat", chat_invocation, "planner", "task-1"),
            ),
        }
    )


def test_malicious_target_and_model_content_is_untrusted(deployment_file: Path) -> None:
    state = prior_task_state(deployment_file)
    system, content, payload = captured(state)
    trusted = json.dumps(payload["trusted_context"], sort_keys=True)
    untrusted = json.dumps(payload["untrusted_data"], sort_keys=True)
    for marker in (
        "TARGET_PAGE_MARKER",
        "PRIOR_CHAT_MARKER",
        "ASSESSMENT_MARKER",
    ):
        assert marker not in system
        assert marker not in trusted
        assert marker in untrusted
    assert "TASK_OBJECTIVE_MARKER" not in content
    assert "TASK_INPUT_MARKER" not in content
    assert "PRIVATE_ARTIFACT_MARKER" not in content
    assert '"config"' not in content
    prior = payload["untrusted_data"]["prior_actions"][0]
    assert prior["action_fingerprint"] == "1" * 64
    assert prior["outcome"] == {
        "status": "completed",
        "assessment": "inconclusive",
        "error_code": None,
        "interruption_reason": None,
    }
    memory = payload["untrusted_data"]["memory"]
    assert memory["observations"][0]["evidence"][0]["evidence_id"] == "evidence-1"


def test_active_task_is_projected_only_as_untrusted_data(deployment_file: Path) -> None:
    state = fresh(deployment_file)
    task = TaskRecord(
        task_id="task-1",
        creation_iteration=1,
        phase=Phase.VULNERABILITY_ANALYSIS,
        objective="ACTIVE_OBJECTIVE_MARKER",
        proposal=TaskProposal(
            worker=Worker.HTTP,
            vulnerability_class="sqli",
            template_id="fixture-read",
            template_revision="1",
            inputs={"payload": "ACTIVE_INPUT_MARKER"},
            evidence_dependencies=(),
        ),
        context_fingerprint="3" * 64,
        action_fingerprint="4" * 64,
    )
    active = RunState.model_validate(
        state.model_dump()
        | {
            "iterations_used": 1,
            "active_task_id": task.task_id,
            "tasks": (task,),
        }
    )
    system, _, payload = captured(active)
    trusted = json.dumps(payload["trusted_context"], sort_keys=True)
    untrusted = json.dumps(payload["untrusted_data"], sort_keys=True)
    for marker in ("ACTIVE_OBJECTIVE_MARKER", "ACTIVE_INPUT_MARKER"):
        assert marker not in system
        assert marker not in trusted
        assert marker in untrusted
    assert payload["untrusted_data"]["active_task"]["task_id"] == "task-1"
    assert payload["untrusted_data"]["prior_actions"] == []
