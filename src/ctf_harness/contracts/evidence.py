"""Evidence references and trace data; no filesystem operations."""

from typing import Literal

from pydantic import AwareDatetime, Field, JsonValue

from ctf_harness.contracts.base import Counter, Identifier, Record, Sha256


class EvidenceMetadata(Record):
    evidence_id: Identifier
    captured_at: AwareDatetime
    task_id: Identifier
    invocation_id: Identifier
    content_hash: Sha256
    artifact_location: Identifier
    kind: Literal["response_body", "dom_text", "network_event", "tool_result"]
    media_type: Identifier
    encoding: Identifier | None
    stored_bytes: Counter
    truncated: bool


class RequestAttempt(Record):
    request_id: Identifier
    task_id: Identifier
    invocation_id: Identifier
    started_at: AwareDatetime
    method: str
    url: str
    source: Identifier = "http"


class PolicyDenial(Record):
    task_id: Identifier
    invocation_id: Identifier
    method: str
    url: str
    source: Identifier
    reason: Identifier
    template_id: Identifier | None = None
    template_revision: Identifier | None = None


class RequestRecord(Record):
    request_id: Identifier
    task_id: Identifier
    invocation_id: Identifier
    started_at: AwareDatetime
    method: Literal["GET", "POST"]
    url: Identifier


class EvidenceReference(Record):
    evidence_id: Identifier
    start: Counter | None = None
    end: Counter | None = None
    offset_unit: Literal["character", "byte"] = "character"


class FlagMatch(Record):
    evidence_id: Identifier
    start: Counter
    end: Counter
    text: str = Field(min_length=1)


class ExecutionEvent(Record):
    event_id: Identifier
    timestamp: AwareDatetime
    kind: Identifier
    iteration: Counter
    task_id: Identifier | None
    details: dict[str, JsonValue]


class MessageRecord(Record):
    message_id: Identifier
    role: Literal["system", "user", "assistant", "tool"]
    content: str
    channel: Literal["planner", "worker"]
    node: Identifier
    task_id: Identifier | None
    invocation_id: Identifier
