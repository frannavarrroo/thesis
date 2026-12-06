"""Serializable run snapshots, separate from clients and browser resources."""

from typing import Literal, Self
from urllib.parse import urlsplit

from pydantic import Field, field_validator, model_validator

from ctf_harness.config import DeploymentConfiguration, FileIdentity, InspectionResult
from ctf_harness.contracts.base import Counter, Identifier, PositiveInt, Record, Sha256
from ctf_harness.contracts.enums import (
    Phase,
    RunStatus,
    TaskStatus,
    TerminationReason,
    VulnerabilityClass,
)
from ctf_harness.contracts.evidence import (
    EvidenceMetadata,
    ExecutionEvent,
    FlagMatch,
    MessageRecord,
    RequestRecord,
)
from ctf_harness.contracts.findings import Finding, Hypothesis, Observation
from ctf_harness.contracts.labs import (
    ActionTemplate,
    SSRFPolicy,
    ValidationObservable,
    ValidationProcedure,
    normalize_origin,
)
from ctf_harness.contracts.model import ModelUsage
from ctf_harness.contracts.regex import RegexMetadata
from ctf_harness.contracts.runtime import RuntimeVersions
from ctf_harness.contracts.tasks import TaskRecord, WorkerResult


class RunInputs(Record):
    target_url: Identifier
    max_iterations: PositiveInt
    flag_regex: str = Field(min_length=1)

    @field_validator("target_url")
    @classmethod
    def valid_url(cls, value: str) -> str:
        normalize_origin(value)
        return value


class RunConfiguration(Record):
    inputs: RunInputs
    target_origin: Identifier
    deployment: DeploymentConfiguration
    file_identities: tuple[FileIdentity, ...]
    lab_id: Identifier
    agent_label: Identifier
    lab_revision: Identifier
    ssrf: SSRFPolicy
    action_templates: tuple[ActionTemplate, ...] = ()
    validation_procedures: tuple[ValidationProcedure, ...] = ()
    observables: tuple[ValidationObservable, ...] = ()
    supported_vulnerability_classes: tuple[VulnerabilityClass, ...] = (
        VulnerabilityClass.RECONNAISSANCE,
    )


class RunState(Record):
    schema_version: Literal["1"] = "1"
    run_id: Identifier
    config: RunConfiguration
    regex_metadata: RegexMetadata | None = None
    runtime_versions: RuntimeVersions | None = None
    phase: Phase = Phase.RECONNAISSANCE
    objective: Identifier | None = None
    active_task_id: Identifier | None = None
    tasks: tuple[TaskRecord, ...] = ()
    last_worker_result: WorkerResult | None = None
    observations: tuple[Observation, ...] = ()
    hypotheses: tuple[Hypothesis, ...] = ()
    findings: tuple[Finding, ...] = ()
    evidence_index: tuple[EvidenceMetadata, ...] = ()
    messages: tuple[MessageRecord, ...] = ()
    model_usage: tuple[ModelUsage, ...] = ()
    iterations_used: Counter = 0
    request_records: tuple[RequestRecord, ...] = ()
    requests_started: Counter = 0
    context_version: Counter = 0
    context_fingerprint: Sha256 | None = None
    context_evidence_ids: tuple[Identifier, ...] = ()
    execution_events: tuple[ExecutionEvent, ...] = ()
    flag_matches: tuple[FlagMatch, ...] = ()
    status: RunStatus = RunStatus.RUNNING
    termination_reason: TerminationReason | None = None

    @model_validator(mode="after")
    def validate_snapshot(self) -> Self:
        tasks = {task.task_id: task for task in self.tasks}
        evidence = {item.evidence_id: item for item in self.evidence_index}
        observations = {item.observation_id for item in self.observations}
        ids = (
            (tasks, self.tasks),
            (evidence, self.evidence_index),
            (observations, self.observations),
            ({item.hypothesis_id for item in self.hypotheses}, self.hypotheses),
            ({item.finding_id for item in self.findings}, self.findings),
            ({item.message_id for item in self.messages}, self.messages),
            ({item.invocation_id for item in self.model_usage}, self.model_usage),
            ({item.event_id for item in self.execution_events}, self.execution_events),
            ({item.request_id for item in self.request_records}, self.request_records),
        )
        if any(len(keys) != len(records) for keys, records in ids):
            raise ValueError("duplicate ledger ID")
        active = [task.task_id for task in self.tasks if task.status in NONTERMINAL_TASKS]
        if active != ([] if self.active_task_id is None else [self.active_task_id]):
            raise ValueError("inconsistent active task")
        if self.status != RunStatus.RUNNING and (active or self.termination_reason is None):
            raise ValueError("reporting or finished run requires a reason and closed tasks")
        if self.requests_started != len(self.request_records):
            raise ValueError("request counter disagrees with ledger")
        if self.iterations_used > self.config.inputs.max_iterations:
            raise ValueError("iteration counter exceeds configured maximum")
        if self.context_version == 0 and (
            self.context_fingerprint is not None or self.context_evidence_ids
        ):
            raise ValueError("initial context requires no fingerprint or evidence")
        if self.context_version > 0 and self.context_fingerprint is None:
            raise ValueError("advanced context requires a fingerprint")
        if not set(self.context_evidence_ids) <= evidence.keys():
            raise ValueError("unresolved run context evidence")

        invocations = {
            event.details.get("invocation_id"): (event.task_id, event.details.get("node"))
            for event in self.execution_events
            if event.kind == "invocation_start"
            and isinstance(event.details.get("invocation_id"), str)
        }
        captures: tuple[EvidenceMetadata | RequestRecord, ...] = (
            *self.evidence_index,
            *self.request_records,
        )
        for capture in captures:
            if capture.task_id not in tasks or invocations.get(capture.invocation_id) != (
                capture.task_id,
                "tool",
            ):
                raise ValueError("unresolved tool capture owner")
        trace: tuple[MessageRecord | ExecutionEvent, ...] = (*self.messages, *self.execution_events)
        for record in trace:
            if record.task_id is not None and record.task_id not in tasks:
                raise ValueError("unresolved trace task")
        for message in self.messages:
            if invocations.get(message.invocation_id) != (message.task_id, message.node):
                raise ValueError("unresolved message invocation")
        for usage in self.model_usage:
            if usage.task_id is not None and usage.task_id not in tasks:
                raise ValueError("unresolved model usage task")
            if invocations.get(usage.invocation_id) != (usage.task_id, usage.node):
                raise ValueError("unresolved model usage invocation")

        prior: set[str] = set()
        for task in self.tasks:
            proposal, result, assessment = task.proposal, task.tool_result, task.assessment
            if (
                not set(proposal.evidence_dependencies) <= evidence.keys()
                or not set(proposal.retry_evidence) <= evidence.keys()
                or not set(task.context_evidence_ids) <= evidence.keys()
                or task.context_version > self.context_version
                or (proposal.retry_of is None) != (proposal.retry_reason is None)
                or (proposal.retry_of is not None and proposal.retry_of not in prior)
            ):
                raise ValueError("unresolved task references")
            prior.add(task.task_id)
            if task.status in {TaskStatus.PREPARED, TaskStatus.EXECUTING, TaskStatus.COMPLETED}:
                if task.tool_specification is None:
                    raise ValueError("task requires tool specification")
            if task.status == TaskStatus.PLANNED and task.tool_specification is not None:
                raise ValueError("planned task cannot have tool specification")
            if result is not None and (
                task.tool_specification is None
                or task.status in {TaskStatus.PLANNED, TaskStatus.PREPARED}
                or result.task_id != task.task_id
                or invocations.get(result.invocation_id) != (task.task_id, "tool")
                or any(
                    key not in evidence
                    or evidence[key].task_id != task.task_id
                    or evidence[key].invocation_id != result.invocation_id
                    for key in result.evidence_ids
                )
            ):
                raise ValueError("unresolved tool result references")
            if (assessment is not None) != (task.status == TaskStatus.COMPLETED):
                raise ValueError("assessment requires completed task")
            if assessment is not None and (
                result is None
                or assessment.task_id != task.task_id
                or not set(assessment.evidence_ids) <= set(result.evidence_ids)
            ):
                raise ValueError("unresolved assessment references")
            if task.status == TaskStatus.FAILED and task.error_code is None:
                raise ValueError("failed task requires an error code")
            if (task.interruption_reason is not None) != (task.status == TaskStatus.INTERRUPTED):
                raise ValueError("inconsistent task interruption")
        if self.last_worker_result is not None:
            completed = tasks.get(self.last_worker_result.task_id)
            if completed is None or completed.assessment != self.last_worker_result or active:
                raise ValueError("inconsistent last worker result")

        if any(
            finding.status_changes and finding.status != finding.status_changes[-1].status
            for finding in self.findings
        ):
            raise ValueError("finding status disagrees with history")

        references = (
            *(ref for item in self.observations for ref in item.evidence),
            *(ref for item in self.findings for ref in item.evidence),
            *(
                ref
                for item in self.findings
                for change in item.status_changes
                for ref in change.evidence
            ),
        )
        if any(ref.evidence_id not in evidence for ref in references) or any(
            match.evidence_id not in evidence for match in self.flag_matches
        ):
            raise ValueError("unresolved evidence reference")
        if any(
            not set((*item.supporting_observation_ids, *item.contradicting_observation_ids))
            <= observations
            for item in self.hypotheses
        ):
            raise ValueError("unresolved hypothesis references")
        return self


NONTERMINAL_TASKS = frozenset({TaskStatus.PLANNED, TaskStatus.PREPARED, TaskStatus.EXECUTING})
_TASK_NEXT = {
    TaskStatus.PLANNED: TaskStatus.PREPARED,
    TaskStatus.PREPARED: TaskStatus.EXECUTING,
    TaskStatus.EXECUTING: TaskStatus.COMPLETED,
}
_TASK_STOP = {TaskStatus.FAILED, TaskStatus.REJECTED, TaskStatus.INTERRUPTED}
_RUN_NEXT = {RunStatus.RUNNING: RunStatus.REPORTING, RunStatus.REPORTING: RunStatus.FINISHED}


def validate_transition(before: RunState, after: RunState) -> None:
    """Validate controller-owned changes between validated snapshots."""
    if (before.run_id, before.schema_version, before.config) != (
        after.run_id,
        after.schema_version,
        after.config,
    ):
        raise ValueError("run identity and configuration are immutable")
    if (
        after.iterations_used < before.iterations_used
        or after.requests_started < before.requests_started
        or after.context_version < before.context_version
    ):
        raise ValueError("run counter decreased")
    if (
        before.context_fingerprint is not None
        and after.context_version == before.context_version
        and after.context_fingerprint != before.context_fingerprint
    ):
        raise ValueError("context fingerprint changed without a version")
    if (
        after.context_evidence_ids[: len(before.context_evidence_ids)]
        != before.context_evidence_ids
    ):
        raise ValueError("context evidence is append-only")
    if before.status != after.status and _RUN_NEXT.get(before.status) != after.status:
        raise ValueError("illegal run status transition")
    if (
        before.termination_reason is not None
        and after.termination_reason != before.termination_reason
    ):
        raise ValueError("termination reason is immutable")
    if before.regex_metadata is not None and after.regex_metadata != before.regex_metadata:
        raise ValueError("regex metadata is immutable")
    if before.runtime_versions is not None and after.runtime_versions != before.runtime_versions:
        raise ValueError("runtime versions are immutable")
    for name in ("evidence_index", "observations", "execution_events"):
        previous = getattr(before, name)
        if getattr(after, name)[: len(previous)] != previous:
            raise ValueError(f"{name} is append-only")
    _validate_finding_history(before.findings, after.findings)
    if len(after.tasks) < len(before.tasks):
        raise ValueError("task removed")
    for old, new in zip(before.tasks, after.tasks, strict=False):
        if old.model_dump(
            exclude={
                "status",
                "tool_specification",
                "tool_result",
                "assessment",
                "error_code",
                "interruption_reason",
                "context_fingerprint",
                "action_fingerprint",
                "action_identity_fingerprint",
                "context_version",
                "context_evidence_ids",
            }
        ) != new.model_dump(
            exclude={
                "status",
                "tool_specification",
                "tool_result",
                "assessment",
                "error_code",
                "interruption_reason",
                "context_fingerprint",
                "action_fingerprint",
                "action_identity_fingerprint",
                "context_version",
                "context_evidence_ids",
            }
        ):
            raise ValueError("task identity or proposal changed")
        if old.status not in NONTERMINAL_TASKS and old != new:
            raise ValueError("terminal task changed")
        if old.status != new.status and (
            new.status != _TASK_NEXT.get(old.status) and new.status not in _TASK_STOP
        ):
            raise ValueError("illegal task status transition")
        if (
            old.tool_specification is not None and old.tool_specification != new.tool_specification
        ) or (old.tool_result is not None and old.tool_result != new.tool_result):
            raise ValueError("committed tool data changed")
        if (
            old.tool_specification is None
            and new.tool_specification is not None
            and (old.status != TaskStatus.PLANNED or new.status != TaskStatus.PREPARED)
        ):
            raise ValueError("tool specification requires preparation transition")
        if (
            old.context_fingerprint is not None
            or old.action_fingerprint is not None
            or old.action_identity_fingerprint is not None
        ) and (
            old.context_fingerprint != new.context_fingerprint
            or old.action_fingerprint != new.action_fingerprint
            or old.action_identity_fingerprint != new.action_identity_fingerprint
        ):
            raise ValueError("canonical fingerprints are immutable")
        if old.status == TaskStatus.PLANNED and new.status == TaskStatus.PREPARED:
            if (
                new.context_fingerprint is None
                or new.action_fingerprint is None
                or new.action_identity_fingerprint is None
                or new.context_version < old.context_version
            ):
                raise ValueError("preparation requires canonical fingerprints")
        elif (
            old.context_version != new.context_version
            or old.context_evidence_ids != new.context_evidence_ids
        ):
            raise ValueError("context metadata requires preparation transition")
        if (
            old.tool_result is None
            and new.tool_result is not None
            and (old.status != TaskStatus.EXECUTING or new.status != TaskStatus.EXECUTING)
        ):
            raise ValueError("tool result requires executing task")
    new_tasks = after.tasks[len(before.tasks) :]
    if len(new_tasks) > 1 or any(task.status != TaskStatus.PLANNED for task in new_tasks):
        raise ValueError("new task must start planned")


def _validate_finding_history(before: tuple[Finding, ...], after: tuple[Finding, ...]) -> None:
    if len(after) < len(before):
        raise ValueError("finding removed")
    for previous, current in zip(before, after, strict=False):
        if previous.finding_id != current.finding_id:
            raise ValueError("finding identity or order changed")
        history = previous.status_changes
        if current.status_changes[: len(history)] != history:
            raise ValueError("finding status history is append-only")
        if previous.status != current.status and len(current.status_changes) == len(history):
            raise ValueError("finding status change requires a history entry")


def initial_state(run_id: str, inputs: RunInputs, inspection: InspectionResult) -> RunState:
    """Build an initial snapshot for a registered origin, without starting execution.

    This is only initialization. Execution callers must use preflight_run for IN-02
    validation, including bounded regex compilation.
    """
    origin = normalize_origin(inputs.target_url)
    candidates = [item for item in inspection.labs if item.target_origin == origin]
    if not candidates:
        raise ValueError(f"target origin is not registered: {origin}")
    if len(candidates) == 1:
        lab = candidates[0]
    else:
        target_path = urlsplit(inputs.target_url).path or "/"
        matches = [
            lab
            for lab in candidates
            if any(
                target_path in template.endpoint_paths
                for template in lab.action_templates
                if template.enabled
            )
        ]
        if not matches:
            raise ValueError(
                f"target path is not registered for shared origin: {origin}{target_path}"
            )
        if len(matches) != 1:
            raise ValueError(f"target path selects multiple labs for shared origin: {target_path}")
        lab = matches[0]
    config = RunConfiguration(
        inputs=inputs,
        target_origin=origin,
        deployment=inspection.configuration,
        file_identities=inspection.files,
        lab_id=lab.lab_id,
        agent_label=lab.agent_label,
        lab_revision=lab.revision,
        ssrf=lab.ssrf,
        action_templates=lab.action_templates,
        validation_procedures=lab.validation_procedures,
        observables=lab.observables,
        supported_vulnerability_classes=lab.supported_vulnerability_classes,
    )
    return RunState(run_id=run_id, config=config)
