"""Injectable application boundaries. Implementations must enforce runtime policy.

These contracts grant no network, filesystem, or execution capabilities by themselves.
"""

from collections.abc import Awaitable, Callable
from typing import Literal, Never, Protocol, TypeVar

from pydantic import JsonValue

from ctf_harness.contracts.base import Identifier, PositiveInt, PositiveSeconds, Record
from ctf_harness.contracts.evidence import (
    EvidenceMetadata,
    EvidenceReference,
    FlagMatch,
    MessageRecord,
    RequestAttempt,
    RequestRecord,
)
from ctf_harness.contracts.model import ReasoningEffort
from ctf_harness.contracts.regex import RegexMetadata
from ctf_harness.contracts.session import SessionContextSnapshot
from ctf_harness.contracts.tasks import ToolResult, ToolSpecification

T = TypeVar("T")


class ModelRequest(Record):
    invocation_id: Identifier
    messages: tuple[MessageRecord, ...]
    output_schema_id: Identifier
    timeout_seconds: PositiveSeconds
    max_output_tokens: PositiveInt
    reasoning_effort: ReasoningEffort | None = None


class ModelResponse(Record):
    content: str
    model_id: Identifier
    usage: dict[str, JsonValue]


class ModelPort(Protocol):
    async def invoke(self, request: ModelRequest) -> ModelResponse: ...


class ModelProviderError(RuntimeError):
    """A sanitized provider failure identified only by a stable diagnostic code."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class ToolExecution(Record):
    task_id: Identifier
    invocation_id: Identifier
    session_context_id: Identifier
    specification: ToolSpecification
    timeout_seconds: PositiveSeconds


class ToolPort(Protocol):
    def session_context(self, session_context_id: Identifier) -> SessionContextSnapshot: ...

    async def execute(
        self, execution: ToolExecution, *, capture: "ToolCapturePort"
    ) -> ToolResult: ...

    def abort(self) -> None: ...

    async def close(self) -> None: ...


class EvidenceWrite(Record):
    metadata: EvidenceMetadata
    content: bytes


class ToolCapturePort(Protocol):
    async def dispatch_request(
        self,
        request: RequestRecord | RequestAttempt,
        dispatch: Callable[[], Awaitable[T]],
        *,
        headers: dict[str, str] | None = None,
        body: bytes = b"",
    ) -> T: ...

    def deny_request(self, attempt: RequestAttempt, reason: str) -> Never: ...

    def append_evidence(self, evidence: EvidenceWrite) -> None: ...


class FlagMatcher(Protocol):
    @property
    def metadata(self) -> RegexMetadata: ...

    def abort(self) -> None: ...

    async def match(
        self, evidence: EvidenceWrite, *, pattern: str, timeout_seconds: float
    ) -> tuple[FlagMatch, ...]: ...


class ToolTimeoutError(TimeoutError):
    """Trusted transport timeout signal; the supervisor also enforces the deadline."""


class RunDeadlineError(TimeoutError):
    """Trusted run deadline signal, after the tool has settled."""


class RequestLimitError(RuntimeError):
    """Trusted request budget signal, after the tool has settled."""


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
