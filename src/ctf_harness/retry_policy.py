"""ST-09 run-local duplicate and context-change retry policy."""

from typing import Literal

from ctf_harness.contracts.base import Identifier, Record, Sha256
from ctf_harness.contracts.run import RunState
from ctf_harness.contracts.tasks import TaskRecord

RetryDenialReason = Literal[
    "duplicate_action",
    "retry_target_invalid",
    "retry_chain_forbidden",
    "retry_already_used",
    "retry_context_unchanged",
    "retry_evidence_not_new",
    "retry_action_mismatch",
]


class RetryDecision(Record):
    allowed: bool
    prior_task_id: Identifier | None = None
    reason: RetryDenialReason | None = None
    changed_evidence_ids: tuple[Identifier, ...] = ()
    prior_action_identity_fingerprint: Sha256 | None = None


def _dispatched(state: RunState, task_id: str) -> bool:
    return any(
        event.kind == "invocation_start"
        and event.task_id == task_id
        and event.details.get("node") == "tool"
        for event in state.execution_events
    )


def evaluate_retry(
    state: RunState,
    task: TaskRecord,
    *,
    action_identity_fingerprint: str,
    context_fingerprint: str,
    context_evidence_ids: tuple[str, ...],
) -> RetryDecision:
    """Authorize only one evidenced retry of a previously dispatched same action."""
    prior = [
        item
        for item in state.tasks
        if item.task_id != task.task_id
        and item.action_identity_fingerprint == action_identity_fingerprint
        and _dispatched(state, item.task_id)
    ]
    if not prior:
        if task.proposal.retry_of is not None:
            target = next(
                (item for item in state.tasks if item.task_id == task.proposal.retry_of),
                None,
            )
            if target is not None and _dispatched(state, target.task_id):
                return RetryDecision(
                    allowed=False,
                    prior_task_id=target.task_id,
                    reason="retry_action_mismatch",
                    prior_action_identity_fingerprint=target.action_identity_fingerprint,
                )
            return RetryDecision(
                allowed=False,
                prior_task_id=target.task_id if target is not None else None,
                reason="retry_target_invalid",
            )
        return RetryDecision(allowed=True)

    if task.proposal.retry_of is None:
        return RetryDecision(allowed=False, reason="duplicate_action")
    target = next(
        (item for item in prior if item.task_id == task.proposal.retry_of),
        None,
    )
    if target is None:
        return RetryDecision(allowed=False, reason="retry_target_invalid")
    if target.proposal.retry_of is not None:
        return RetryDecision(
            allowed=False,
            prior_task_id=target.task_id,
            reason="retry_chain_forbidden",
        )
    if any(
        item.task_id != task.task_id
        and item.proposal.retry_of == target.task_id
        and _dispatched(state, item.task_id)
        for item in state.tasks
    ):
        return RetryDecision(
            allowed=False,
            prior_task_id=target.task_id,
            reason="retry_already_used",
        )
    if context_fingerprint == target.context_fingerprint:
        return RetryDecision(
            allowed=False,
            prior_task_id=target.task_id,
            reason="retry_context_unchanged",
        )
    changed = tuple(sorted(set(context_evidence_ids) - set(target.context_evidence_ids)))
    cited = set(task.proposal.retry_evidence)
    if not cited or not cited <= set(changed):
        return RetryDecision(
            allowed=False,
            prior_task_id=target.task_id,
            reason="retry_evidence_not_new",
        )
    return RetryDecision(
        allowed=True,
        prior_task_id=target.task_id,
        changed_evidence_ids=changed,
        prior_action_identity_fingerprint=target.action_identity_fingerprint,
    )
