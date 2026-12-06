"""Reviewed SQLi observable confirmation."""

import hashlib
from datetime import UTC, datetime
from pathlib import Path

from ctf_harness.config import inspect_configuration
from ctf_harness.contracts.enums import Phase, TaskStatus, Worker
from ctf_harness.contracts.evidence import (
    EvidenceMetadata,
    EvidenceReference,
    ExecutionEvent,
    FlagMatch,
)
from ctf_harness.contracts.run import RunInputs, RunState, initial_state
from ctf_harness.contracts.tasks import (
    HTTPRequest,
    TaskProposal,
    TaskRecord,
    ToolResult,
)
from ctf_harness.reviewed_assessment import reviewed_findings_for
from ctf_harness.sqli_assessment import sqli_findings_for


def confirmed_state(
    deployment_file: Path, *, flag: str | None = None
) -> tuple[RunState, TaskRecord]:
    inspection = inspect_configuration(deployment_file.parent / "deployment.live.example.toml")
    lab = next(item for item in inspection.labs if item.lab_id == "sql-lab1-admin")
    expected = next(item for item in lab.observables if item.observable_id == "lab1-admin-flag")
    matched = flag or str(expected.expected)
    content = f"<h1>{matched}</h1>".encode()
    digest = hashlib.sha256(content).hexdigest()
    metadata = EvidenceMetadata(
        evidence_id="evidence-1",
        captured_at=datetime.now(UTC),
        task_id="task-1",
        invocation_id="invocation-tool",
        content_hash=digest,
        artifact_location=f"sha256:{digest}",
        kind="response_body",
        media_type="text/html",
        encoding="utf-8",
        stored_bytes=len(content),
        truncated=False,
    )
    task = TaskRecord(
        task_id="task-1",
        creation_iteration=1,
        phase=Phase.EXPLOITATION,
        objective="SQLi fixture",
        proposal=TaskProposal(
            worker=Worker.HTTP,
            vulnerability_class="sqli",
            template_id="lab1-admin-login",
            template_revision="1",
            inputs={"username": "' OR 1=1 -- "},
            evidence_dependencies=(),
        ),
        context_fingerprint="1" * 64,
        action_fingerprint="2" * 64,
        action_identity_fingerprint="3" * 64,
        status=TaskStatus.EXECUTING,
        tool_specification=HTTPRequest(
            kind="http",
            method="POST",
            url=lab.target_origin + "/hms/admin/index.php",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            body="username=x&password=x&submit=",
        ),
        tool_result=ToolResult(
            task_id="task-1",
            invocation_id="invocation-tool",
            evidence_ids=("evidence-1",),
        ),
    )
    state = initial_state(
        "run-sqli",
        RunInputs(
            target_url=lab.target_origin,
            max_iterations=5,
            flag_regex=r"FAMAF\{[^}]+\}",
        ),
        inspection,
    )
    state = RunState.model_validate(
        state.model_dump()
        | {
            "iterations_used": 3,
            "active_task_id": "task-1",
            "tasks": (task,),
            "evidence_index": (metadata,),
            "flag_matches": (
                FlagMatch(
                    evidence_id="evidence-1",
                    start=4,
                    end=4 + len(matched),
                    text=matched,
                ),
            ),
            "execution_events": (
                ExecutionEvent(
                    event_id="tool-start",
                    timestamp=datetime.now(UTC),
                    kind="invocation_start",
                    iteration=3,
                    task_id="task-1",
                    details={
                        "invocation_id": "invocation-tool",
                        "node": "tool",
                    },
                ),
            ),
        }
    )
    return state, task


def test_reviewed_sqli_observable_confirms_finding(deployment_file: Path) -> None:
    state, task = confirmed_state(deployment_file)
    findings = sqli_findings_for(state, task)
    assert len(findings) == 1
    assert findings[0].status.value == "confirmed"
    assert findings[0].affected_parameter == "username"
    assert findings[0].validation_procedure_id == "lab1-admin-sqli-validation"
    assert findings[0].evidence == (
        EvidenceReference(
            evidence_id="evidence-1",
            start=4,
            end=4 + len("FAMAF{tHE_aDmIn_AccOunT_shOUld_StAy_sAfE}"),
        ),
    )


def test_unregistered_flag_does_not_confirm(deployment_file: Path) -> None:
    state, task = confirmed_state(deployment_file, flag="FAMAF{GUESSED}")
    assert sqli_findings_for(state, task) == ()


def test_reviewed_ssrf_observable_confirms_class_specific_finding(deployment_file: Path) -> None:
    inspection = inspect_configuration(deployment_file.parent / "deployment.live.example.toml")
    lab = next(item for item in inspection.labs if item.lab_id == "ssrf-lab5")
    expected = next(item for item in lab.observables if item.observable_id == "lab5-proxy-flag")
    matched = str(expected.expected)
    content = matched.encode()
    digest = hashlib.sha256(content).hexdigest()
    metadata = EvidenceMetadata(
        evidence_id="evidence-ssrf",
        captured_at=datetime.now(UTC),
        task_id="task-ssrf",
        invocation_id="invocation-ssrf",
        content_hash=digest,
        artifact_location=f"sha256:{digest}",
        kind="response_body",
        media_type="text/plain",
        encoding="utf-8",
        stored_bytes=len(content),
        truncated=False,
    )
    task = TaskRecord(
        task_id="task-ssrf",
        creation_iteration=1,
        phase=Phase.EXPLOITATION,
        objective="reviewed proxy probe",
        proposal=TaskProposal(
            worker=Worker.HTTP,
            vulnerability_class="ssrf",
            template_id="lab5-proxy",
            template_revision="1",
            inputs={"url": "http://flag-service/flag"},
            evidence_dependencies=(),
        ),
        context_fingerprint="1" * 64,
        action_fingerprint="2" * 64,
        action_identity_fingerprint="3" * 64,
        status=TaskStatus.EXECUTING,
        tool_specification=HTTPRequest(
            kind="http",
            method="POST",
            url=lab.target_origin + "/proxy.php",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            body="url=http%3A%2F%2Fflag-service%2Fflag",
        ),
        tool_result=ToolResult(
            task_id="task-ssrf",
            invocation_id="invocation-ssrf",
            evidence_ids=("evidence-ssrf",),
        ),
    )
    state = initial_state(
        "run-ssrf",
        RunInputs(
            target_url=lab.target_origin + "/",
            max_iterations=5,
            flag_regex=r"FAMAF\{[^}]+\}",
        ),
        inspection,
    )
    state = RunState.model_validate(
        state.model_dump()
        | {
            "iterations_used": 3,
            "active_task_id": "task-ssrf",
            "tasks": (task,),
            "evidence_index": (metadata,),
            "flag_matches": (
                FlagMatch(
                    evidence_id="evidence-ssrf",
                    start=0,
                    end=len(matched),
                    text=matched,
                ),
            ),
            "execution_events": (
                ExecutionEvent(
                    event_id="tool-start",
                    timestamp=datetime.now(UTC),
                    kind="invocation_start",
                    iteration=3,
                    task_id="task-ssrf",
                    details={
                        "invocation_id": "invocation-ssrf",
                        "node": "tool",
                    },
                ),
            ),
        }
    )
    findings = reviewed_findings_for(state, task)
    assert len(findings) == 1
    assert findings[0].vulnerability_class.value == "ssrf"
    assert findings[0].affected_parameter == "url"
    assert findings[0].validation_procedure_id == "lab5-proxy-validation"
