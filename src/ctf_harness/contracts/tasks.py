"""Task ledger records and restricted model proposals."""

from typing import Annotated, Literal, Self

from pydantic import Field, JsonValue, StringConstraints, model_validator

from ctf_harness.contracts.base import Counter, Identifier, Record, Sha256
from ctf_harness.contracts.enums import (
    Assessment,
    EvidenceBasis,
    Phase,
    TaskStatus,
    VulnerabilityClass,
    Worker,
)
from ctf_harness.contracts.evidence import EvidenceReference

PlannerReasoning = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]


class TaskProposal(Record):
    worker: Worker
    vulnerability_class: VulnerabilityClass
    template_id: Identifier
    template_revision: Identifier
    inputs: dict[str, JsonValue]
    evidence_dependencies: tuple[Identifier, ...]
    retry_of: Identifier | None = None
    retry_reason: Identifier | None = None
    retry_evidence: tuple[Identifier, ...] = ()

    @model_validator(mode="after")
    def coherent_retry(self) -> Self:
        if (self.retry_of is None) != (self.retry_reason is None):
            raise ValueError("retry target and reason must appear together")
        if self.retry_of is None and self.retry_evidence:
            raise ValueError("non-retry task cannot cite retry evidence")
        if self.retry_of is not None and not self.retry_evidence:
            raise ValueError("retry requires changed evidence")
        return self


class PlanTask(Record):
    kind: Literal["task"]
    reasoning: PlannerReasoning
    phase: Phase
    transition_reason: Identifier
    objective: Identifier
    task: TaskProposal


class TaskExhausted(Record):
    kind: Literal["task_exhausted"]
    reasoning: PlannerReasoning
    reason: Identifier


PlannerDecision = Annotated[PlanTask | TaskExhausted, Field(discriminator="kind")]


class PlannerDecisionOutput(Record):
    """Structured-output envelope; the provider unwraps the flat decision."""

    decision: PlannerDecision


class HTTPRequest(Record):
    kind: Literal["http"]
    method: Literal["GET", "POST"]
    url: Identifier
    headers: dict[str, str]
    body: str | None = None


class BrowserStep(Record):
    operation: Literal["navigate", "fill", "click", "capture_text"]
    selector: Identifier | None = None
    value: str | None = None


class BrowserAction(Record):
    kind: Literal["browser"]
    steps: Annotated[tuple[BrowserStep, ...], Field(min_length=1)]


ToolSpecification = Annotated[HTTPRequest | BrowserAction, Field(discriminator="kind")]


class WorkerPreparation(Record):
    task_id: Identifier
    tool: ToolSpecification


class ToolResult(Record):
    task_id: Identifier
    invocation_id: Identifier
    evidence_ids: tuple[Identifier, ...]
    error_code: Identifier | None = None


class WorkerResult(Record):
    observation_spans: tuple[EvidenceReference, ...] = ()
    task_id: Identifier
    assessment: Assessment
    evidence_basis: EvidenceBasis
    evidence_ids: tuple[Identifier, ...]
    explanation: Identifier

    @model_validator(mode="after")
    def positive_requires_non_reflection_evidence(self) -> Self:
        if self.assessment == Assessment.POSITIVE and self.evidence_basis in {
            EvidenceBasis.REFLECTION_ONLY,
            EvidenceBasis.NO_CHANGE,
        }:
            raise ValueError("positive assessment requires non-reflection evidence")
        return self


class TaskRecord(Record):
    task_id: Identifier
    creation_iteration: Counter
    phase: Phase
    objective: Identifier
    proposal: TaskProposal
    context_fingerprint: Sha256 | None = None
    action_fingerprint: Sha256 | None = None
    action_identity_fingerprint: Sha256 | None = None
    context_version: Counter = 0
    context_evidence_ids: tuple[Identifier, ...] = ()
    status: TaskStatus = TaskStatus.PLANNED
    tool_specification: ToolSpecification | None = None
    tool_result: ToolResult | None = None
    assessment: WorkerResult | None = None
    error_code: Identifier | None = None
    interruption_reason: Identifier | None = None

    @model_validator(mode="after")
    def fingerprints_match_lifecycle(self) -> Self:
        canonical = (
            self.context_fingerprint is not None
            and self.action_fingerprint is not None
            and self.action_identity_fingerprint is not None
        )
        if (
            self.status
            in {
                TaskStatus.PREPARED,
                TaskStatus.EXECUTING,
                TaskStatus.COMPLETED,
            }
            and not canonical
        ):
            raise ValueError("prepared tasks require canonical fingerprints")
        if self.status == TaskStatus.PLANNED and canonical:
            raise ValueError("planned tasks cannot have canonical fingerprints")
        return self
