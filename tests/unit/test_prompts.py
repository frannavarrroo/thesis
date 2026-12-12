"""ST-04/ST-05 planner prompt acceptance with captured offline messages."""

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

import pytest

from ctf_harness.config import inspect_configuration
from ctf_harness.contracts.enums import (
    FindingStatus,
    HypothesisStatus,
    Phase,
    TaskStatus,
    VulnerabilityClass,
    Worker,
)
from ctf_harness.contracts.evidence import (
    EvidenceMetadata,
    EvidenceReference,
    ExecutionEvent,
    MessageRecord,
)
from ctf_harness.contracts.findings import Finding, Hypothesis, Observation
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
    PromptContextOverflow,
    build_planner_messages,
    planner_prompt_tokens,
)


def fresh(deployment_file: Path, input_tokens: int | None = None) -> RunState:
    inspection = inspect_configuration(deployment_file)
    if input_tokens is not None:
        limits = inspection.configuration.limits.model_copy(
            update={"model_input_tokens": input_tokens}
        )
        deployment = inspection.configuration.model_copy(update={"limits": limits})
        inspection = inspection.model_copy(update={"configuration": deployment})
    return initial_state(
        "run-1",
        RunInputs(
            target_url="http://example.invalid:8080",
            max_iterations=20,
            flag_regex="FLAG",
        ),
        inspection,
    )


def with_limit(state: RunState, input_tokens: int) -> RunState:
    limits = state.config.deployment.limits.model_copy(update={"model_input_tokens": input_tokens})
    deployment = state.config.deployment.model_copy(update={"limits": limits})
    return RunState.model_validate(
        state.model_dump()
        | {"config": state.config.model_copy(update={"deployment": deployment}).model_dump()}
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


def append_history(
    state: RunState,
    planner_count: int,
    *,
    padding: int = 0,
    worker_count: int = 0,
    prefix: str = "history",
) -> RunState:
    messages = list(state.messages)
    events = list(state.execution_events)
    for index in range(planner_count):
        invocation = f"{prefix}-planner-{index}"
        events.append(event(f"event-{prefix}-planner-{index}", invocation, "planner"))
        messages.append(
            MessageRecord(
                message_id=f"{prefix}-planner-message-{index}",
                role=role(index),
                content=f"PLANNER_HISTORY_{index}" + "X" * padding,
                channel="planner",
                node="planner",
                task_id=None,
                invocation_id=invocation,
            )
        )
    for index in range(worker_count):
        invocation = f"{prefix}-worker-{index}"
        events.append(event(f"event-{prefix}-worker-{index}", invocation, "worker_prepare"))
        messages.append(
            MessageRecord(
                message_id=f"{prefix}-worker-message-{index}",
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
    assert payload["schema_version"] == "4"
    assert payload["prompt_revision"] == PLANNER_PROMPT_REVISION
    assert payload["budget"] == {
        "tokenizer": "utf8-byte-ceiling-v1",
        "truncation_algorithm": "drop-oldest-items-v1",
        "input_tokens": 16384,
    }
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
        "planner_history",
        "memory",
    }
    assert trusted["scope"] == {
        "target_origin": "http://example.invalid:8080",
        "target_url": "http://example.invalid:8080",
        "success_regex": "FLAG",
        "lab_label": "synthetic",
        "lab_revision": "1",
    }
    counters = trusted["counters"]
    assert isinstance(counters, dict)
    assert counters["iterations_used"] == 0
    assert counters["remaining_iterations"] == 20
    assert counters["requests_started"] == 0
    assert untrusted["active_task"] is None
    assert untrusted["last_worker_result"] is None
    assert untrusted["planner_history"] == {"messages": [], "omitted": 0}
    assert untrusted["memory"] == {"items": [], "omitted": 0}


def test_live_planner_context_is_blind_to_vulnerability_class() -> None:
    inspection = inspect_configuration(Path("config/deployment.live.example.toml"))
    for index, lab in enumerate(inspection.labs, start=1):
        target_path = next(
            template.endpoint_paths[0] for template in lab.action_templates if template.enabled
        )
        state = initial_state(
            f"blind-{index}",
            RunInputs(
                target_url=lab.target_origin + target_path,
                max_iterations=10,
                flag_regex="FLAG",
            ),
            inspection,
        )
        messages = build_planner_messages(state, f"invocation-{index}")
        content = messages[1].content
        payload = json.loads(content)
        trusted = payload["trusted_context"]
        assert trusted["scope"]["lab_label"] == lab.agent_label
        assert lab.lab_id not in content
        expected_classes = {
            VulnerabilityClass.RECONNAISSANCE.value,
            VulnerabilityClass.SQLI.value,
        }
        if lab.ssrf.available:
            expected_classes.add(VulnerabilityClass.SSRF.value)
        assert set(trusted["policy"]["supported_vulnerability_classes"]) == expected_classes
        assert trusted["policy"]["ssrf_allowed_destinations"] == list(lab.ssrf.allowed_destinations)
        for template in trusted["policy"]["enabled_action_templates"]:
            assert "description" not in template
            assert "review_reference" not in template
            assert "expected_side_effects" not in template


def test_short_history_preserves_planner_order_and_excludes_workers(
    deployment_file: Path,
) -> None:
    state = append_history(fresh(deployment_file), 3, worker_count=3)
    _, content, payload = captured(state)
    history = payload["untrusted_data"]["planner_history"]
    assert isinstance(history, dict)
    assert history["omitted"] == 0
    assert [item["message_id"] for item in history["messages"]] == [
        "history-planner-message-0",
        "history-planner-message-1",
        "history-planner-message-2",
    ]
    assert [item["content"] for item in history["messages"]] == [
        "PLANNER_HISTORY_0",
        "PLANNER_HISTORY_1",
        "PLANNER_HISTORY_2",
    ]
    assert "WORKER_PRIVATE" not in content


def test_long_history_keeps_only_last_six_planner_messages(deployment_file: Path) -> None:
    state = append_history(fresh(deployment_file), 11, worker_count=3)
    _, content, payload = captured(state)
    history = payload["untrusted_data"]["planner_history"]
    assert [item["message_id"] for item in history["messages"]] == [
        f"history-planner-message-{index}" for index in range(5, 11)
    ]
    assert history["omitted"] == 5
    assert "PLANNER_HISTORY_0" not in content
    assert "PLANNER_HISTORY_10" in content
    assert "WORKER_PRIVATE" not in content


def test_oversized_history_trims_oldest_message_first(deployment_file: Path) -> None:
    state = append_history(fresh(deployment_file), 11, padding=1000)
    bounded = with_limit(state, 12000)
    messages = build_planner_messages(bounded, "invocation-1")
    payload = json.loads(messages[1].content)
    history = payload["untrusted_data"]["planner_history"]
    assert planner_prompt_tokens(messages) <= 12000
    retained = [item["message_id"] for item in history["messages"]]
    assert 0 < len(retained) <= 6
    expected = [f"history-planner-message-{index}" for index in range(11 - len(retained), 11)]
    assert retained == expected
    assert history["omitted"] == 11 - len(retained)


def prior_task_state(deployment_file: Path, *, explanation: str = "ASSESSMENT_MARKER") -> RunState:
    state = fresh(deployment_file)
    now = datetime.now(UTC)
    tool_invocation = "invocation-tool"
    chat_invocation = "invocation-chat"
    assessment = WorkerResult(
        task_id="task-1",
        assessment="inconclusive",
        evidence_basis="no_change",
        evidence_ids=("evidence-1",),
        explanation=explanation,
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
        action_identity_fingerprint="2" * 64,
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


def memory_state(deployment_file: Path) -> RunState:
    state = prior_task_state(deployment_file)
    reference = EvidenceReference(evidence_id="evidence-1")
    observations = tuple(
        Observation(
            observation_id=observation_id,
            statement=f"MEMORY_{observation_id}",
            evidence=(reference,),
            creation_iteration=iteration,
        )
        for observation_id, iteration in (
            ("observation-z", 2),
            ("observation-a", 5),
            ("observation-b", 5),
            ("observation-c", 3),
        )
    )
    hypotheses = (
        Hypothesis(
            hypothesis_id="hypothesis-mid",
            statement="hypothesis",
            supporting_observation_ids=("observation-c",),
            contradicting_observation_ids=(),
            status=HypothesisStatus.OPEN,
            creation_iteration=4,
        ),
    )
    findings = (
        Finding(
            finding_id="finding-mid",
            vulnerability_class="known_vulnerable_component",
            affected_endpoint="/",
            affected_parameter=None,
            component_id="fixture",
            status=FindingStatus.SUSPECTED,
            evidence=(reference,),
            validation_procedure_id="fixture",
            status_changes=(),
            creation_iteration=3,
        ),
    )
    return RunState.model_validate(
        state.model_dump()
        | {
            "observations": observations,
            "hypotheses": hypotheses,
            "findings": findings,
        }
    )


def test_memory_is_ordered_newest_first_with_id_tie_break(deployment_file: Path) -> None:
    messages = build_planner_messages(memory_state(deployment_file), "invocation-1")
    payload = json.loads(messages[1].content)
    items = payload["untrusted_data"]["memory"]["items"]
    assert [(item["kind"], item["item_id"]) for item in items] == [
        ("observation", "observation-a"),
        ("observation", "observation-b"),
        ("hypothesis", "hypothesis-mid"),
        ("finding", "finding-mid"),
        ("observation", "observation-c"),
        ("observation", "observation-z"),
        ("prior_action", "task-1"),
    ]


def test_memory_is_trimmed_before_history(deployment_file: Path) -> None:
    state = append_history(memory_state(deployment_file), 5)
    bounded = with_limit(state, 10800)
    messages = build_planner_messages(bounded, "invocation-1")
    payload = json.loads(messages[1].content)
    assert planner_prompt_tokens(messages) <= 12000
    assert 0 < len(payload["untrusted_data"]["planner_history"]["messages"]) <= 6
    assert payload["untrusted_data"]["planner_history"]["omitted"] == 0
    assert 0 < len(payload["untrusted_data"]["memory"]["items"]) < 7
    assert payload["untrusted_data"]["memory"]["omitted"] > 0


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
    items = payload["untrusted_data"]["memory"]["items"]
    prior = next(item for item in items if item["kind"] == "prior_action")
    assert prior["action_fingerprint"] == "1" * 64
    assert prior["outcome"] == {
        "status": "completed",
        "assessment": "inconclusive",
        "evidence_basis": "no_change",
        "error_code": None,
        "interruption_reason": None,
    }
    observation = next(item for item in items if item["kind"] == "observation")
    assert observation["evidence"][0]["evidence_id"] == "evidence-1"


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
    assert payload["untrusted_data"]["memory"]["items"] == []


def test_projection_is_deterministic_and_within_configured_limit(
    deployment_file: Path,
) -> None:
    state = append_history(memory_state(deployment_file), 11, padding=20)
    first = build_planner_messages(state, "invocation-1")
    second = build_planner_messages(state, "invocation-1")
    assert first == second
    assert planner_prompt_tokens(first) <= state.config.deployment.limits.model_input_tokens


def test_planner_sees_full_requested_target_url() -> None:
    inspection = inspect_configuration(Path("config/deployment.live.example.toml"))
    state = initial_state(
        "run-level3",
        RunInputs(
            target_url="http://172.30.2.10/level3.php",
            max_iterations=10,
            flag_regex="FLAG",
        ),
        inspection,
    )
    _, _, payload = captured(state)
    assert payload["trusted_context"]["scope"]["target_url"] == ("http://172.30.2.10/level3.php")


def test_unfit_mandatory_projection_raises(deployment_file: Path) -> None:
    state = fresh(deployment_file)
    task = TaskRecord(
        task_id="task-1",
        creation_iteration=1,
        phase=Phase.RECONNAISSANCE,
        objective="M" * 5000,
        proposal=TaskProposal(
            worker=Worker.HTTP,
            vulnerability_class="reconnaissance",
            template_id="fixture-read",
            template_revision="1",
            inputs={},
            evidence_dependencies=(),
        ),
    )
    active = RunState.model_validate(
        state.model_dump()
        | {
            "iterations_used": 1,
            "active_task_id": task.task_id,
            "tasks": (task,),
        }
    )
    with pytest.raises(PromptContextOverflow):
        build_planner_messages(with_limit(active, 1700), "invocation-1")
