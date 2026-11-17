"""Injectable application boundaries. Implementations must enforce runtime policy.

These contracts grant no network, filesystem, or execution capabilities by themselves.
"""

from typing import Literal, Protocol

from pydantic import JsonValue

from ctf_harness.contracts.base import Identifier, PositiveInt, PositiveSeconds, Record
from ctf_harness.contracts.evidence import EvidenceMetadata, EvidenceReference, MessageRecord
from ctf_harness.contracts.tasks import ToolResult, ToolSpecification


class ModelRequest(Record):
    invocation_id: Identifier
    messages: tuple[MessageRecord, ...]
    output_schema_id: Identifier
    timeout_seconds: PositiveSeconds
    max_output_tokens: PositiveInt


class ModelResponse(Record):
    content: str
    model_id: Identifier
    usage: dict[str, JsonValue]


class ModelPort(Protocol):
    async def invoke(self, request: ModelRequest) -> ModelResponse: ...


class ToolExecution(Record):
    task_id: Identifier
    invocation_id: Identifier
    specification: ToolSpecification
    timeout_seconds: PositiveSeconds


class ToolPort(Protocol):
    async def execute(self, execution: ToolExecution) -> ToolResult: ...

    async def close(self) -> None: ...


class EvidenceWrite(Record):
    metadata: EvidenceMetadata
    content: bytes


class EvidenceStore(Protocol):
    def append(self, evidence: EvidenceWrite) -> None: ...

    def read(self, reference: EvidenceReference) -> bytes: ...


class ValidationRequest(Record):
    procedure_id: Identifier
    evidence: tuple[EvidenceReference, ...]


class ValidationResult(Record):
    assessment: Literal["confirmed", "refuted", "inconclusive"]
    evidence: tuple[EvidenceReference, ...]
    explanation: Identifier


class ValidationPort(Protocol):
    def assess(self, request: ValidationRequest) -> ValidationResult: ...
