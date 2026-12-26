"""ST-06 fresh worker prompt projection acceptance."""

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from ctf_harness.config import inspect_configuration
from ctf_harness.contracts.enums import Phase, TaskStatus, Worker
from ctf_harness.contracts.evidence import (
    EvidenceMetadata,
    EvidenceReference,
    ExecutionEvent,
    MessageRecord,
)
from ctf_harness.contracts.findings import Observation
from ctf_harness.contracts.labs import ActionTemplate, RequestRule
from ctf_harness.contracts.run import RunInputs, RunState, initial_state
from ctf_harness.contracts.tasks import (
    HTTPRequest,
    TaskProposal,
    TaskRecord,
    ToolResult,
)
from ctf_harness.ports import EvidenceWrite
from ctf_harness.prompts import (
    PLANNER_SYSTEM_PROMPT,
    PROMPT_REVISION,
    WORKER_INTERPRET_SYSTEM_PROMPT,
    WORKER_PREPARE_SYSTEM_PROMPT,
    PromptContextOverflow,
    build_worker_messages,
    prompt_tokens,
)
from ctf_harness.testing.capture import InMemoryEvidenceStore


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


def task(
    task_id: str = "task-1",
    *,
    objective: str = "assigned worker experiment",
    status: TaskStatus = TaskStatus.PLANNED,
    dependencies: tuple[str, ...] = (),
    inputs: dict[str, Any] | None = None,
    tool_specification: HTTPRequest | None = None,
    tool_result: ToolResult | None = None,
    interruption_reason: str | None = None,
) -> TaskRecord:
    return TaskRecord(
        task_id=task_id,
        creation_iteration=1,
        phase=Phase.RECONNAISSANCE,
        objective=objective,
        proposal=TaskProposal(
            worker=Worker.HTTP,
            vulnerability_class="reconnaissance",
            template_id="fixture-read",
            template_revision="1",
            inputs=inputs or {},
            evidence_dependencies=dependencies,
        ),
        context_fingerprint=(
            "0" * 64
            if status in {TaskStatus.PREPARED, TaskStatus.EXECUTING, TaskStatus.COMPLETED}
            else None
        ),
        action_fingerprint=(
            "1" * 64
            if status in {TaskStatus.PREPARED, TaskStatus.EXECUTING, TaskStatus.COMPLETED}
            else None
        ),
        action_identity_fingerprint=(
            "2" * 64
            if status in {TaskStatus.PREPARED, TaskStatus.EXECUTING, TaskStatus.COMPLETED}
            else None
        ),
        status=status,
        tool_specification=tool_specification,
        tool_result=tool_result,
        interruption_reason=interruption_reason,
    )


def active_state(state: RunState, active: TaskRecord, **updates: object) -> RunState:
    return RunState.model_validate(
        state.model_dump()
        | {
            "iterations_used": 3,
            "active_task_id": active.task_id,
            "tasks": (active,),
        }
        | updates
    )


def captured(
    state: RunState,
    stage: str = "worker_prepare",
    invocation: str = "invocation-1",
    store: InMemoryEvidenceStore | None = None,
) -> tuple[str, str, dict[str, Any]]:
    if stage == "worker_prepare":
        messages = build_worker_messages(state, "worker_prepare", invocation, store)
    else:
        messages = build_worker_messages(state, "worker_interpret", invocation, store)
    payload = json.loads(messages[1].content)
    assert isinstance(payload, dict)
    return messages[0].content, messages[1].content, payload


def event(event_id: str, invocation: str, node: str, task_id: str | None) -> ExecutionEvent:
    return ExecutionEvent(
        event_id=event_id,
        timestamp=datetime.now(UTC),
        kind="invocation_start",
        iteration=1,
        task_id=task_id,
        details={"invocation_id": invocation, "node": node},
    )


def test_prepare_prompt_has_mandatory_trusted_and_untrusted_fields(
    deployment_file: Path,
) -> None:
    state = active_state(fresh(deployment_file), task())
    system, _, payload = captured(state)
    assert system == WORKER_PREPARE_SYSTEM_PROMPT
    assert payload["prompt_revision"] == PROMPT_REVISION
    assert payload["budget"] == {
        "tokenizer": "utf8-byte-ceiling-v1",
        "truncation_algorithm": "drop-oldest-items-v1",
        "input_tokens": 16384,
    }
    trusted = payload["trusted_context"]
    assert set(trusted) == {
        "worker",
        "target_origin",
        "target_url",
        "lab_label",
        "lab_revision",
        "session_context_id",
        "policy",
        "permitted_template",
        "limits",
        "remaining",
    }
    assert trusted["worker"] == "HTTPWorker"
    assert trusted["target_origin"] == "http://example.invalid:8080"
    assert trusted["target_url"] == "http://example.invalid:8080"
    assert trusted["lab_label"] == "synthetic"
    assert trusted["session_context_id"] == "session:run-1"
    assert trusted["policy"] == {
        "allowed_methods": ["GET", "POST"],
        "origin_only": True,
        "read_only": True,
        "ssrf_allowed_destinations": [],
    }
    assert trusted["permitted_template"] == {
        "template_id": "fixture-read",
        "template_revision": "1",
        "permitted": False,
        "definition": None,
    }
    assert trusted["remaining"]["remaining_iterations"] == 17
    assert trusted["remaining"]["remaining_requests"] == 100
    untrusted = payload["untrusted_data"]
    assert untrusted["stage"] == "worker_prepare"
    assert untrusted["task"]["task_id"] == "task-1"
    assert untrusted["task"]["tool_specification"] is None
    assert untrusted["relevant_observations"] == {"items": [], "omitted": 0}
    assert "tool_result" not in untrusted


@pytest.mark.parametrize("enabled", [True, False])
def test_template_permission_matches_enabled_manifest_record(
    deployment_file: Path, enabled: bool
) -> None:
    state = fresh(deployment_file)
    template = ActionTemplate(
        template_id="fixture-read",
        revision="1",
        description="fixture",
        methods=("GET",),
        endpoint_paths=("/",),
        parameter_constraints={},
        browser_steps=(),
        expected_side_effects=(),
        review_reference="fixture",
        enabled=enabled,
        request_rules=(RequestRule(method="GET", path="/"),),
    )
    config = state.config.model_copy(update={"action_templates": (template,)})
    state = RunState.model_validate(state.model_dump() | {"config": config.model_dump()})
    state = active_state(state, task())
    _, _, payload = captured(state)
    permission = payload["trusted_context"]["permitted_template"]
    assert permission["permitted"] is enabled
    assert (permission["definition"] is not None) is enabled


def test_live_worker_context_is_blind_to_internal_lab_identity() -> None:
    inspection = inspect_configuration(Path("config/deployment.live.example.toml"))
    state = initial_state(
        "blind-worker",
        RunInputs(
            target_url="http://172.30.2.10/level1.php",
            max_iterations=10,
            flag_regex="FLAG",
        ),
        inspection,
    )
    proposal = TaskProposal(
        worker=Worker.HTTP,
        vulnerability_class="sqli",
        template_id="lab2-level1",
        template_revision="1",
        inputs={"q": "'"},
        evidence_dependencies=(),
    )
    active = task().model_copy(update={"proposal": proposal})
    _, content, payload = captured(active_state(state, active))
    trusted = payload["trusted_context"]
    definition = trusted["permitted_template"]["definition"]
    assert trusted["lab_label"] == "lab-2"
    assert "sql-lab2-level1" not in content
    assert definition is not None
    assert "description" not in definition
    assert "review_reference" not in definition
    assert definition["allowed_vulnerability_classes"] == ["sqli"]
    assert definition["ssrf_destination_fields"] == []


def dependency_state(deployment_file: Path, *, padding: int = 0) -> RunState:
    state = fresh(deployment_file)
    now = datetime.now(UTC)
    active = task(dependencies=("evidence-related",))
    evidence = (
        EvidenceMetadata(
            evidence_id="evidence-related",
            captured_at=now,
            task_id="task-1",
            invocation_id="invocation-related",
            content_hash="2" * 64,
            artifact_location="fixture",
            kind="response_body",
            media_type="text/plain",
            encoding="utf-8",
            stored_bytes=10,
            truncated=False,
        ),
        EvidenceMetadata(
            evidence_id="evidence-unrelated",
            captured_at=now,
            task_id="task-1",
            invocation_id="invocation-unrelated",
            content_hash="3" * 64,
            artifact_location="fixture",
            kind="response_body",
            media_type="text/plain",
            encoding="utf-8",
            stored_bytes=10,
            truncated=False,
        ),
    )
    observations = (
        Observation(
            observation_id="related-old",
            statement="RELATED_OLD" + "X" * padding,
            evidence=(EvidenceReference(evidence_id="evidence-related"),),
            creation_iteration=2,
        ),
        Observation(
            observation_id="related-new",
            statement="RELATED_NEW" + "X" * padding,
            evidence=(EvidenceReference(evidence_id="evidence-related"),),
            creation_iteration=4,
        ),
        Observation(
            observation_id="unrelated",
            statement="UNRELATED_PRIVATE",
            evidence=(EvidenceReference(evidence_id="evidence-unrelated"),),
            creation_iteration=5,
        ),
    )
    return active_state(
        state,
        active,
        observations=observations,
        evidence_index=evidence,
        execution_events=(
            event("event-related", "invocation-related", "tool", "task-1"),
            event("event-unrelated", "invocation-unrelated", "tool", "task-1"),
        ),
    )


def test_relevant_observations_follow_evidence_dependencies(deployment_file: Path) -> None:
    _, content, payload = captured(dependency_state(deployment_file))
    observations = payload["untrusted_data"]["relevant_observations"]["items"]
    assert [item["item_id"] for item in observations] == ["related-new", "related-old"]
    assert "UNRELATED_PRIVATE" not in content


def test_prepare_and_interpret_have_distinct_tool_result_context(
    deployment_file: Path,
) -> None:
    result = ToolResult(
        task_id="task-1",
        invocation_id="invocation-result",
        evidence_ids=(),
    )
    executing = task(
        status=TaskStatus.EXECUTING,
        tool_specification=HTTPRequest(
            kind="http",
            method="GET",
            url="http://example.invalid:8080/",
            headers={},
        ),
        tool_result=result,
    )
    state = active_state(
        fresh(deployment_file),
        executing,
        execution_events=(event("event-result", "invocation-result", "tool", "task-1"),),
    )
    prepare_system, _, prepare = captured(state, "worker_prepare")
    interpret_system, _, interpret = captured(state, "worker_interpret")
    assert prepare_system == WORKER_PREPARE_SYSTEM_PROMPT
    assert interpret_system == WORKER_INTERPRET_SYSTEM_PROMPT
    assert "tool_result" not in prepare["untrusted_data"]
    assert prepare["untrusted_data"]["task"]["tool_specification"]["kind"] == "http"
    assert interpret["untrusted_data"]["tool_result"]["invocation_id"] == "invocation-result"
    assert interpret["untrusted_data"]["task"]["tool_specification"]["kind"] == "http"


def test_prompts_require_valid_spans_and_explicit_template_inputs() -> None:
    planner_lower = PLANNER_SYSTEM_PROMPT.lower()
    planner_prose = " ".join(PLANNER_SYSTEM_PROMPT.split())
    assert PLANNER_SYSTEM_PROMPT.startswith("# ROLE")
    assert "SQL injection (`sqli`) and SSRF only" in PLANNER_SYSTEM_PROMPT
    assert "## WORKERS AND CAPABILITIES" in PLANNER_SYSTEM_PROMPT
    assert "## POLICY AND TEMPLATES" in PLANNER_SYSTEM_PROMPT
    assert "## REASONING" in PLANNER_SYSTEM_PROMPT
    assert "## READ-ONLY AND NON-DESTRUCTIVE PAYLOADS" in PLANNER_SYSTEM_PROMPT
    assert "## STRATEGY AND ADAPTATION" in PLANNER_SYSTEM_PROMPT
    assert "## HARD RULES" in PLANNER_SYSTEM_PROMPT
    assert "exactly one actionable task" in PLANNER_SYSTEM_PROMPT
    assert "HTTPWorker" in PLANNER_SYSTEM_PROMPT
    assert "BrowserWorker" in PLANNER_SYSTEM_PROMPT
    assert "browser_sequence" in PLANNER_SYSTEM_PROMPT
    assert "ssrf_allowed_destinations" in PLANNER_SYSTEM_PROMPT
    assert "free-form prose" in PLANNER_SYSTEM_PROMPT
    assert "without labeled sections or numbered lists" in PLANNER_SYSTEM_PROMPT
    assert "critical cybersecurity expert" in PLANNER_SYSTEM_PROMPT
    assert "last worker assessment" in PLANNER_SYSTEM_PROMPT
    assert "corresponding observation" in PLANNER_SYSTEM_PROMPT
    assert "primary objective is to retrieve the flag" in planner_prose
    assert "not merely to explore the target" in planner_prose
    assert "Do not repeat a previously attempted action" in planner_prose
    assert "Reconnaissance is not mandatory to repeat" in planner_prose
    assert "Never propose a destructive payload" in planner_prose
    assert "evidence_dependencies" in PLANNER_SYSTEM_PROMPT
    assert "exact same" in PLANNER_SYSTEM_PROMPT
    assert "Changing any payload or input" in PLANNER_SYSTEM_PROMPT
    assert "form's action URL" in planner_prose
    assert "not disclosed" in PLANNER_SYSTEM_PROMPT
    assert "UNION" not in PLANNER_SYSTEM_PROMPT
    assert "ERROR-BASED" not in PLANNER_SYSTEM_PROMPT
    assert "Identify table names" not in PLANNER_SYSTEM_PROMPT
    assert "Identify column names" not in PLANNER_SYSTEM_PROMPT
    assert "## SQL INJECTION" not in PLANNER_SYSTEM_PROMPT
    assert "## FILTER EVIDENCE" not in PLANNER_SYSTEM_PROMPT
    assert "mysql_syntax_check" not in PLANNER_SYSTEM_PROMPT
    assert "CVE" not in PLANNER_SYSTEM_PROMPT
    assert "new_intents" not in PLANNER_SYSTEM_PROMPT
    for term in ("filter", "filtering", "sanitiz", "waf", "blacklist"):
        assert term not in planner_lower
    assert '"observation_spans":[]' in WORKER_INTERPRET_SYSTEM_PROMPT


def test_planner_distinguishes_evidence_ids_from_observation_ids() -> None:
    prompt = " ".join(PLANNER_SYSTEM_PROMPT.split())
    assert (
        "Both `evidence_dependencies` and `retry_evidence` MUST use evidence IDs from "
        "the trusted evidence index. NEVER use observation IDs"
    ) in prompt
    assert "Never use observation IDs in either field." in prompt
    assert "0 <= start < end" in WORKER_INTERPRET_SYSTEM_PROMPT
    assert "MUST refer only to" in WORKER_INTERPRET_SYSTEM_PROMPT
    assert "evidence listed in `untrusted_data.tool_result.evidence_ids`" in (
        WORKER_INTERPRET_SYSTEM_PROMPT
    )
    assert "comparison context only" in WORKER_INTERPRET_SYSTEM_PROMPT
    assert "MUST NOT be cited" in WORKER_INTERPRET_SYSTEM_PROMPT
    assert "Security-relevant discovered values MUST appear" in (WORKER_INTERPRET_SYSTEM_PROMPT)
    assert "database, schema, table, and column names" in WORKER_INTERPRET_SYSTEM_PROMPT
    assert "outline is a hint, not an allowlist" in WORKER_INTERPRET_SYSTEM_PROMPT
    assert "durable planner memory" in WORKER_INTERPRET_SYSTEM_PROMPT
    assert "contiguous span covering the relevant result block" in (WORKER_INTERPRET_SYSTEM_PROMPT)
    assert "Database and schema metadata names are not generic boilerplate" in (
        WORKER_INTERPRET_SYSTEM_PROMPT
    )
    assert WORKER_INTERPRET_SYSTEM_PROMPT.startswith("# ROLE")
    assert "## REQUIRED REVIEW ORDER" in WORKER_INTERPRET_SYSTEM_PROMPT
    assert "## REQUIRED EXPLANATION FORMAT" in WORKER_INTERPRET_SYSTEM_PROMPT
    assert "task.proposal.inputs" in WORKER_INTERPRET_SYSTEM_PROMPT
    assert "task.tool_specification" in WORKER_INTERPRET_SYSTEM_PROMPT
    assert "reflection=<exact|encoded|mutated|absent" in WORKER_INTERPRET_SYSTEM_PROMPT
    assert "table_names=<found:name1,name2|none>" in WORKER_INTERPRET_SYSTEM_PROMPT
    assert "column_names=<found:name1,name2|none>" in WORKER_INTERPRET_SYSTEM_PROMPT
    assert "Do not omit a label" in WORKER_INTERPRET_SYSTEM_PROMPT
    assert "SQL keywords are intact in the reflection" in WORKER_INTERPRET_SYSTEM_PROMPT
    assert '"evidence_basis": "result_data|state_change|error|metadata' in (
        WORKER_INTERPRET_SYSTEM_PROMPT
    )
    assert "reflection_only" in WORKER_INTERPRET_SYSTEM_PROMPT
    assert "positive result requires the" in WORKER_INTERPRET_SYSTEM_PROMPT
    assert "Never return `assessment=positive`" in WORKER_INTERPRET_SYSTEM_PROMPT
    assert "submit_form" not in WORKER_INTERPRET_SYSTEM_PROMPT
    assert "SQLiOutput" not in WORKER_INTERPRET_SYSTEM_PROMPT
    assert "proposed_blacklist" not in WORKER_INTERPRET_SYSTEM_PROMPT
    assert "flag_retrieved" not in WORKER_INTERPRET_SYSTEM_PROMPT
    assert "must appear as ?q=" in WORKER_PREPARE_SYSTEM_PROMPT
    assert "Percent-encode every task input" in WORKER_PREPARE_SYSTEM_PROMPT
    assert "replace spaces with %20" in WORKER_PREPARE_SYSTEM_PROMPT
    assert "fixed query or form field" in WORKER_PREPARE_SYSTEM_PROMPT
    assert "reviewed value is empty" in WORKER_PREPARE_SYSTEM_PROMPT
    assert "submit`" in WORKER_PREPARE_SYSTEM_PROMPT
    assert "`submit=`" in WORKER_PREPARE_SYSTEM_PROMPT
    assert "`template_request_denied`" in WORKER_PREPARE_SYSTEM_PROMPT
    assert "application/x-www-form-urlencoded" in WORKER_PREPARE_SYSTEM_PROMPT
    assert '"method":"GET|POST|null"' in WORKER_PREPARE_SYSTEM_PROMPT
    assert '"headers":[{"name":"header_name","value":"header_value"}]' in (
        WORKER_PREPARE_SYSTEM_PROMPT
    )
    assert "Every browser step must include" in WORKER_PREPARE_SYSTEM_PROMPT
    assert '"offset_unit": "character|byte"' in WORKER_INTERPRET_SYSTEM_PROMPT
    assert "Every field is required" in WORKER_INTERPRET_SYSTEM_PROMPT


def test_interpret_prompt_contains_bounded_current_evidence(deployment_file: Path) -> None:
    content = (
        b"<html><title>Admin Login</title>"
        b'<form action="/login" method="post">'
        b'<input type="text" name="username">'
        b"</form>"
        b"<div>63 tables: CHARACTER_SETS unc_accounts web_level1_sqli</div>"
        b"</html>"
    )
    digest = hashlib.sha256(content).hexdigest()
    metadata = EvidenceMetadata(
        evidence_id="current-evidence",
        captured_at=datetime.now(UTC),
        task_id="task-1",
        invocation_id="invocation-result",
        content_hash=digest,
        artifact_location=f"sha256:{digest}",
        kind="response_body",
        media_type="text/html",
        encoding="utf-8",
        stored_bytes=len(content),
        truncated=False,
    )
    result = ToolResult(
        task_id="task-1",
        invocation_id="invocation-result",
        evidence_ids=("current-evidence",),
    )
    executing = task(
        status=TaskStatus.EXECUTING,
        tool_specification=HTTPRequest(
            kind="http",
            method="GET",
            url="http://example.invalid:8080/",
            headers={},
        ),
        tool_result=result,
    )
    state = active_state(
        fresh(deployment_file),
        executing,
        evidence_index=(metadata,),
        execution_events=(event("event-result", "invocation-result", "tool", "task-1"),),
    )
    store = InMemoryEvidenceStore()
    store.append(EvidenceWrite(metadata=metadata, content=content))
    _, _, payload = captured(state, "worker_interpret", store=store)
    evidence = payload["untrusted_data"]["tool_evidence"]
    assert evidence["omitted"] == 0
    (item,) = evidence["items"]
    assert item["evidence_id"] == "current-evidence"
    assert item["kind"] == "response_body"
    assert item["media_type"] == "text/html"
    assert item["truncated"] is False
    assert item["character_count"] == len(content)
    assert item["excerpt_characters"] == len(content)
    assert item["text"] == content.decode()
    for table_name in ("CHARACTER_SETS", "unc_accounts", "web_level1_sqli"):
        assert table_name in item["text"]
        assert all(table_name not in entry["label"] for entry in item["outline"])
    assert item["outline_omitted"] == 0
    assert [(entry["kind"], entry["label"]) for entry in item["outline"]] == [
        ("title", "Admin Login"),
        ("form", "form action=/login method=post"),
        ("input", "input type=text name=username"),
    ]


def test_oversized_interpret_evidence_is_trimmed_and_marked(deployment_file: Path) -> None:
    content = b"<html>" + b"X" * 5000 + b"</html>"
    digest = hashlib.sha256(content).hexdigest()
    metadata = EvidenceMetadata(
        evidence_id="large-evidence",
        captured_at=datetime.now(UTC),
        task_id="task-1",
        invocation_id="invocation-result",
        content_hash=digest,
        artifact_location=f"sha256:{digest}",
        kind="response_body",
        media_type="text/html",
        encoding="utf-8",
        stored_bytes=len(content),
        truncated=False,
    )
    result = ToolResult(
        task_id="task-1",
        invocation_id="invocation-result",
        evidence_ids=("large-evidence",),
    )
    executing = task(
        status=TaskStatus.EXECUTING,
        tool_specification=HTTPRequest(
            kind="http",
            method="GET",
            url="http://example.invalid:8080/",
            headers={},
        ),
        tool_result=result,
    )
    state = with_limit(
        active_state(
            fresh(deployment_file),
            executing,
            evidence_index=(metadata,),
            execution_events=(event("event-result", "invocation-result", "tool", "task-1"),),
        ),
        12000,
    )
    store = InMemoryEvidenceStore()
    store.append(EvidenceWrite(metadata=metadata, content=content))
    messages = build_worker_messages(state, "worker_interpret", "invocation-1", store)
    payload = json.loads(messages[1].content)
    evidence = payload["untrusted_data"]["tool_evidence"]
    assert prompt_tokens(messages) <= 12000
    assert evidence["omitted"] == 0
    assert len(evidence["items"]) == 1
    assert evidence["items"][0]["truncated"] is True
    assert len(evidence["items"][0]["text"]) < len(content)


def test_worker_prompt_excludes_prior_task_and_private_conversation(
    deployment_file: Path,
) -> None:
    prior = task(
        task_id="task-prior",
        objective="PRIOR_TASK_OBJECTIVE",
        status=TaskStatus.INTERRUPTED,
        inputs={"private": "PRIOR_TASK_INPUT"},
        interruption_reason="fixture",
    )
    active = task(task_id="task-current", objective="CURRENT_TASK_OBJECTIVE")
    message = MessageRecord(
        message_id="private-worker-message",
        role="assistant",
        content="PRIOR_WORKER_PRIVATE",
        channel="worker",
        node="worker_prepare",
        task_id="task-prior",
        invocation_id="invocation-private",
    )
    planner_message = MessageRecord(
        message_id="private-planner-message",
        role="assistant",
        content="PLANNER_PRIVATE",
        channel="planner",
        node="planner",
        task_id="task-prior",
        invocation_id="invocation-planner-private",
    )
    state = RunState.model_validate(
        fresh(deployment_file).model_dump()
        | {
            "iterations_used": 3,
            "active_task_id": "task-current",
            "tasks": (prior, active),
            "messages": (message, planner_message),
            "execution_events": (
                event("event-private", "invocation-private", "worker_prepare", "task-prior"),
                event(
                    "event-planner-private",
                    "invocation-planner-private",
                    "planner",
                    "task-prior",
                ),
            ),
        }
    )
    _, content, payload = captured(state)
    assert payload["untrusted_data"]["task"]["task_id"] == "task-current"
    for marker in (
        "PRIOR_TASK_OBJECTIVE",
        "PRIOR_TASK_INPUT",
        "PRIOR_WORKER_PRIVATE",
        "PLANNER_PRIVATE",
    ):
        assert marker not in content


def test_worker_projection_is_deterministic_and_within_limit(deployment_file: Path) -> None:
    state = dependency_state(deployment_file)
    first = build_worker_messages(state, "worker_prepare", "invocation-1")
    second = build_worker_messages(state, "worker_prepare", "invocation-1")
    assert first == second
    assert prompt_tokens(first) <= state.config.deployment.limits.model_input_tokens


def test_worker_observations_are_trimmed_and_marked(deployment_file: Path) -> None:
    state = with_limit(dependency_state(deployment_file, padding=500), 4300)
    messages = build_worker_messages(state, "worker_prepare", "invocation-1")
    payload = json.loads(messages[1].content)
    observations = payload["untrusted_data"]["relevant_observations"]
    assert prompt_tokens(messages) <= 4300
    assert observations["omitted"] > 0
    assert len(observations["items"]) < 2
    if observations["items"]:
        assert observations["items"][0]["item_id"] == "related-new"


def test_worker_mandatory_overflow_raises(deployment_file: Path) -> None:
    state = active_state(fresh(deployment_file), task(objective="M" * 5000))
    with pytest.raises(PromptContextOverflow):
        build_worker_messages(with_limit(state, 2400), "worker_prepare", "invocation-1")
