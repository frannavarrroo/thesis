"""Serializable run snapshots, separate from clients and browser resources."""

from typing import Literal

from pydantic import Field, field_validator

from ctf_harness.config import DeploymentConfiguration, FileIdentity, InspectionResult
from ctf_harness.contracts.base import Counter, Identifier, PositiveInt, Record
from ctf_harness.contracts.enums import Phase, RunStatus, TerminationReason
from ctf_harness.contracts.evidence import (
    EvidenceMetadata,
    ExecutionEvent,
    FlagMatch,
    MessageRecord,
    RequestRecord,
)
from ctf_harness.contracts.findings import Finding, Hypothesis, Observation
from ctf_harness.contracts.labs import ActionTemplate, normalize_origin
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
    lab_revision: Identifier
    action_templates: tuple[ActionTemplate, ...] = ()


class RunState(Record):
    schema_version: Literal["1"] = "1"
    run_id: Identifier
    config: RunConfiguration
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
    iterations_used: Counter = 0
    request_records: tuple[RequestRecord, ...] = ()
    requests_started: Counter = 0
    execution_events: tuple[ExecutionEvent, ...] = ()
    flag_matches: tuple[FlagMatch, ...] = ()
    status: RunStatus = RunStatus.RUNNING
    termination_reason: TerminationReason | None = None


def initial_state(run_id: str, inputs: RunInputs, inspection: InspectionResult) -> RunState:
    """Build an initial snapshot for a registered origin, without starting execution.

    This is only initialization. Execution callers must use preflight_run for IN-02
    validation, including bounded regex compilation.
    """
    origin = normalize_origin(inputs.target_url)
    lab = next((item for item in inspection.labs if item.target_origin == origin), None)
    if lab is None:
        raise ValueError(f"target origin is not registered: {origin}")
    config = RunConfiguration(
        inputs=inputs,
        target_origin=origin,
        deployment=inspection.configuration,
        file_identities=inspection.files,
        lab_id=lab.lab_id,
        lab_revision=lab.revision,
        action_templates=lab.action_templates,
    )
    return RunState(run_id=run_id, config=config)
