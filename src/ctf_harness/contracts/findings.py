"""Evidence-linked knowledge records; schemas do not establish truth."""

from typing import Annotated

from pydantic import Field

from ctf_harness.contracts.base import Counter, Identifier, Record
from ctf_harness.contracts.enums import FindingStatus, HypothesisStatus, VulnerabilityClass
from ctf_harness.contracts.evidence import EvidenceReference


class Observation(Record):
    observation_id: Identifier
    statement: str = Field(min_length=1)
    evidence: Annotated[tuple[EvidenceReference, ...], Field(min_length=1)]
    creation_iteration: Counter


class Hypothesis(Record):
    hypothesis_id: Identifier
    statement: Identifier
    supporting_observation_ids: tuple[Identifier, ...]
    contradicting_observation_ids: tuple[Identifier, ...]
    status: HypothesisStatus
    creation_iteration: Counter = 0


class FindingStatusChange(Record):
    status: FindingStatus
    iteration: Counter
    evidence: tuple[EvidenceReference, ...]
    reason: Identifier


class Finding(Record):
    finding_id: Identifier
    vulnerability_class: VulnerabilityClass
    affected_endpoint: Identifier
    affected_parameter: Identifier | None
    component_id: Identifier | None
    observed_version: Identifier | None = None
    advisory_reference: Identifier | None = None
    status: FindingStatus
    evidence: Annotated[tuple[EvidenceReference, ...], Field(min_length=1)]
    validation_procedure_id: Identifier
    status_changes: tuple[FindingStatusChange, ...]
    creation_iteration: Counter = 0
