"""ST-09 duplicate and evidence-backed retry policy."""

from datetime import UTC, datetime
from pathlib import Path

from ctf_harness.config import inspect_configuration
from ctf_harness.contracts.enums import Phase, TaskStatus, Worker
from ctf_harness.contracts.evidence import EvidenceMetadata, ExecutionEvent
from ctf_harness.contracts.run import RunInputs, RunState, initial_state
from ctf_harness.contracts.tasks import TaskProposal, TaskRecord
from ctf_harness.retry_policy import evaluate_retry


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


def task(
    task_id: str,
    *,
    status: TaskStatus,
    identity: str = "1" * 64,
    context: str = "a" * 64,
    retry_of: str | None = None,
    retry_evidence: tuple[str, ...] = (),
    context_evidence_ids: tuple[str, ...] = (),
) -> TaskRecord:
    return TaskRecord(
        task_id=task_id,
        creation_iteration=1,
        phase=Phase.RECONNAISSANCE,
        objective=f"task {task_id}",
        proposal=TaskProposal(
            worker=Worker.HTTP,
            vulnerability_class="sqli",
            template_id="fixture-read",
            template_revision="1",
            inputs={"payload": "same"},
            evidence_dependencies=(),
            retry_of=retry_of,
            retry_reason="context changed" if retry_of is not None else None,
            retry_evidence=retry_evidence,
        ),
        status=status,
        context_fingerprint=(
            context
            if status in {TaskStatus.PREPARED, TaskStatus.EXECUTING, TaskStatus.COMPLETED}
            or status == TaskStatus.INTERRUPTED
            else None
        ),
        action_fingerprint="2" * 64 if status == TaskStatus.INTERRUPTED else None,
        action_identity_fingerprint=(identity if status == TaskStatus.INTERRUPTED else None),
        context_evidence_ids=context_evidence_ids,
        interruption_reason="fixture" if status == TaskStatus.INTERRUPTED else None,
    )


def event(task_id: str) -> ExecutionEvent:
    return ExecutionEvent(
        event_id=f"event-{task_id}",
        timestamp=datetime.now(UTC),
        kind="invocation_start",
        iteration=1,
        task_id=task_id,
        details={"invocation_id": f"tool-{task_id}", "node": "tool"},
    )


def evidence(evidence_id: str, task_id: str) -> EvidenceMetadata:
    return EvidenceMetadata(
        evidence_id=evidence_id,
        captured_at=datetime.now(UTC),
        task_id=task_id,
        invocation_id=f"tool-{task_id}",
        content_hash="3" * 64,
        artifact_location="fixture",
        kind="network_event",
        media_type="application/json",
        encoding="utf-8",
        stored_bytes=10,
        truncated=False,
    )


def state_with(deployment_file: Path, *tasks: TaskRecord) -> RunState:
    state = fresh(deployment_file)
    current = tasks[-1]
    priors = tasks[:-1]
    return RunState.model_validate(
        state.model_dump()
        | {
            "iterations_used": 3,
            "context_version": 1,
            "context_fingerprint": "f" * 64,
            "context_evidence_ids": (),
            "active_task_id": current.task_id,
            "tasks": tasks,
            "execution_events": tuple(event(item.task_id) for item in priors),
            "evidence_index": (
                evidence("new-evidence", priors[0].task_id),
                evidence("old-evidence", priors[0].task_id),
            ),
        }
    )


def test_duplicate_without_retry_reference_is_denied(
    deployment_file: Path,
) -> None:
    prior = task("task-1", status=TaskStatus.INTERRUPTED)
    current = task("task-2", status=TaskStatus.PLANNED)
    decision = evaluate_retry(
        state_with(deployment_file, prior, current),
        current,
        action_identity_fingerprint="1" * 64,
        context_fingerprint="a" * 64,
        context_evidence_ids=(),
    )
    assert not decision.allowed and decision.reason == "duplicate_action"


def test_changed_action_with_retry_reference_is_classified_as_mismatch(
    deployment_file: Path,
) -> None:
    prior = task("task-1", status=TaskStatus.INTERRUPTED)
    current = task(
        "task-2",
        status=TaskStatus.PLANNED,
        retry_of="task-1",
        retry_evidence=("new-evidence",),
    )
    decision = evaluate_retry(
        state_with(deployment_file, prior, current),
        current,
        action_identity_fingerprint="9" * 64,
        context_fingerprint="b" * 64,
        context_evidence_ids=("new-evidence",),
    )
    assert not decision.allowed
    assert decision.reason == "retry_action_mismatch"
    assert decision.prior_task_id == "task-1"
    assert decision.prior_action_identity_fingerprint == "1" * 64


def test_retry_requires_changed_context_and_new_evidence(
    deployment_file: Path,
) -> None:
    prior = task("task-1", status=TaskStatus.INTERRUPTED)
    current = task(
        "task-2",
        status=TaskStatus.PLANNED,
        retry_of="task-1",
        retry_evidence=("new-evidence",),
    )
    unchanged = evaluate_retry(
        state_with(deployment_file, prior, current),
        current,
        action_identity_fingerprint="1" * 64,
        context_fingerprint="a" * 64,
        context_evidence_ids=("new-evidence",),
    )
    assert not unchanged.allowed and unchanged.reason == "retry_context_unchanged"
    old_only = evaluate_retry(
        state_with(deployment_file, prior, current),
        current,
        action_identity_fingerprint="1" * 64,
        context_fingerprint="b" * 64,
        context_evidence_ids=("old-evidence",),
    )
    assert not old_only.allowed and old_only.reason == "retry_evidence_not_new"
    accepted = evaluate_retry(
        state_with(deployment_file, prior, current),
        current,
        action_identity_fingerprint="1" * 64,
        context_fingerprint="b" * 64,
        context_evidence_ids=("new-evidence",),
    )
    assert accepted.allowed and accepted.prior_task_id == "task-1"
    assert accepted.changed_evidence_ids == ("new-evidence",)
    assert accepted.prior_action_identity_fingerprint == "1" * 64


def test_retry_chain_and_second_retry_are_denied(deployment_file: Path) -> None:
    root = task("root", status=TaskStatus.INTERRUPTED)
    retry = task(
        "retry",
        status=TaskStatus.INTERRUPTED,
        retry_of="root",
        retry_evidence=("new-evidence",),
    )
    chain = task(
        "chain",
        status=TaskStatus.PLANNED,
        retry_of="retry",
        retry_evidence=("new-evidence",),
    )
    chain_decision = evaluate_retry(
        state_with(deployment_file, root, retry, chain),
        chain,
        action_identity_fingerprint="1" * 64,
        context_fingerprint="c" * 64,
        context_evidence_ids=("new-evidence",),
    )
    assert not chain_decision.allowed
    assert chain_decision.reason == "retry_chain_forbidden"

    second = task(
        "second",
        status=TaskStatus.PLANNED,
        retry_of="root",
        retry_evidence=("new-evidence",),
    )
    second_decision = evaluate_retry(
        state_with(deployment_file, root, retry, second),
        second,
        action_identity_fingerprint="1" * 64,
        context_fingerprint="c" * 64,
        context_evidence_ids=("new-evidence",),
    )
    assert not second_decision.allowed
    assert second_decision.reason == "retry_already_used"
