"""Run boundary and default placeholder; live execution remains unavailable."""

from typing import Literal, Protocol

from ctf_harness.contracts.base import Counter, Identifier, Record
from ctf_harness.contracts.enums import TerminationReason
from ctf_harness.contracts.evidence import (
    EvidenceMetadata,
    ExecutionEvent,
    FlagMatch,
    RequestRecord,
)
from ctf_harness.contracts.model import ModelUsage
from ctf_harness.contracts.regex import RegexMetadata
from ctf_harness.contracts.report import ReportArtifacts, RunReport
from ctf_harness.contracts.run import RunInputs, RunState
from ctf_harness.contracts.tasks import TaskRecord
from ctf_harness.rejected_output import RejectedOutputArtifact
from ctf_harness.streaming import RunStreamSink


class RunOutcome(Record):
    """Terminal interface result containing the RP-01 report and artifact metadata."""

    schema_version: Literal["1"] = "1"
    run_id: Identifier
    inputs: RunInputs
    lab_id: Identifier
    status: Literal["finished"] = "finished"
    termination_reason: TerminationReason
    iterations_used: Counter
    requests_started: Counter
    execution_mode: Literal["mock", "live"]
    report: RunReport | None = None
    report_artifacts: ReportArtifacts | None = None
    report_persistence_failed: bool = False
    regex_metadata: RegexMetadata | None = None
    rejected_outputs: tuple[RejectedOutputArtifact, ...] = ()
    evidence_storage_failed: bool = False
    diagnostic_code: Identifier | None = None
    tasks: tuple[TaskRecord, ...] = ()
    evidence_index: tuple[EvidenceMetadata, ...] = ()
    model_usage: tuple[ModelUsage, ...] = ()
    request_records: tuple[RequestRecord, ...] = ()
    flag_matches: tuple[FlagMatch, ...] = ()
    policy_denials: tuple[ExecutionEvent, ...] = ()


class RunExecutor(Protocol):
    async def execute(
        self, state: RunState, *, event_sink: RunStreamSink | None = None
    ) -> RunOutcome: ...


def failure_outcome(state: RunState, diagnostic_code: str) -> RunOutcome:
    return RunOutcome(
        run_id=state.run_id,
        inputs=state.config.inputs,
        lab_id=state.config.lab_id,
        termination_reason=TerminationReason.FATAL_ERROR,
        iterations_used=state.iterations_used,
        requests_started=state.requests_started,
        execution_mode="mock",
        regex_metadata=state.regex_metadata,
        diagnostic_code=diagnostic_code,
        tasks=state.tasks,
        evidence_index=state.evidence_index,
        request_records=state.request_records,
        flag_matches=state.flag_matches,
    )


class MockRunExecutor:
    """Fail explicitly rather than inventing evidence or a successful run."""

    async def execute(
        self, state: RunState, *, event_sink: RunStreamSink | None = None
    ) -> RunOutcome:
        return failure_outcome(state, "runtime_not_implemented")
