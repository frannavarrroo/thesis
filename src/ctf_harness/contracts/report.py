"""Versioned deterministic terminal run report."""

from typing import Literal

from pydantic import AwareDatetime, Field

from ctf_harness.config import FileIdentity, Limits, VersionConfiguration
from ctf_harness.contracts.base import Counter, Identifier, Record, Sha256
from ctf_harness.contracts.enums import Phase, TerminationReason
from ctf_harness.contracts.evidence import EvidenceMetadata, ExecutionEvent, FlagMatch
from ctf_harness.contracts.findings import Finding, Hypothesis, Observation
from ctf_harness.contracts.model import ModelUsage
from ctf_harness.contracts.regex import RegexMetadata
from ctf_harness.contracts.run import RunInputs
from ctf_harness.contracts.runtime import RuntimeVersions
from ctf_harness.contracts.tasks import TaskRecord


class ReportVersions(Record):
    runtime: RuntimeVersions
    deployment: VersionConfiguration
    provider: Identifier | None
    model_id: Identifier | None
    worker_model_id: Identifier | None
    mutable_alias: bool
    tokenizer: Identifier
    prompt_truncation: Identifier
    regex: RegexMetadata | None


class ReportCounters(Record):
    iterations_used: Counter
    requests_started: Counter
    elapsed_seconds: float = Field(ge=0.0, allow_inf_nan=False)


class PhaseTransition(Record):
    iteration: Counter
    previous: Phase
    phase: Phase
    objective: Identifier
    reason: Identifier


class ReportError(Record):
    node: Identifier
    iteration: Counter
    task_id: Identifier | None
    code: Identifier


class CaptureCoverage(Record):
    textual_media_types: tuple[Identifier, ...]
    decoding: Identifier
    truncation: Identifier
    stored_response_bytes: int
    evidence_count: Counter
    evidence_by_kind: dict[Identifier, Counter]
    truncated_evidence_ids: tuple[Identifier, ...]
    matching_incomplete: bool


class FlagEvidence(Record):
    match: FlagMatch
    evidence: EvidenceMetadata


class ReportConclusion(Record):
    flag_found: bool
    confirmed_finding_ids: tuple[Identifier, ...]
    inconclusive: bool


class ArtifactFile(Record):
    relative_path: Identifier
    sha256: Sha256
    byte_count: Counter


class ReportArtifacts(Record):
    directory: Identifier
    json_file: ArtifactFile
    markdown_file: ArtifactFile
    evidence: tuple[ArtifactFile, ...]


class RunReport(Record):
    schema_version: Literal["2"] = "2"
    report_id: Sha256
    generated_at: AwareDatetime
    run_id: Identifier
    configuration_id: Sha256
    lab_id: Identifier
    lab_revision: Identifier
    target_origin: Identifier
    inputs: RunInputs
    execution_mode: Literal["mock", "live"]
    versions: ReportVersions
    file_identities: tuple[FileIdentity, ...]
    limits: Limits
    capture: CaptureCoverage
    started_at: AwareDatetime
    completed_at: AwareDatetime
    counters: ReportCounters
    termination_reason: TerminationReason
    conclusion: ReportConclusion
    diagnostic_code: Identifier | None
    flag: FlagEvidence | None
    tasks: tuple[TaskRecord, ...]
    observations: tuple[Observation, ...]
    hypotheses: tuple[Hypothesis, ...]
    findings: tuple[Finding, ...]
    evidence_index: tuple[EvidenceMetadata, ...]
    model_usage: tuple[ModelUsage, ...]
    phase_transitions: tuple[PhaseTransition, ...]
    policy_denials: tuple[ExecutionEvent, ...]
    errors: tuple[ReportError, ...]
