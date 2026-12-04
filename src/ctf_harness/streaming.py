"""Typed, non-authoritative LangGraph execution events for CLI debugging."""

import json
import sys
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Literal, TextIO

from pydantic import AwareDatetime, JsonValue

from ctf_harness.contracts.base import Counter, Identifier, Record

type RunStreamEventType = Literal[
    "node_start",
    "node_end",
    "node_error",
    "route",
    "model_request",
    "model_response",
    "model_error",
]


class RunStreamEvent(Record):
    schema_version: Literal["1"] = "1"
    sequence: Counter
    timestamp: AwareDatetime
    event_type: RunStreamEventType
    run_id: Identifier
    node: Identifier
    iteration: Counter
    invocation_id: Identifier | None
    payload: dict[str, JsonValue]


type RunStreamSink = Callable[[RunStreamEvent], None]


def make_run_stream_event(
    *,
    sequence: int,
    event_type: RunStreamEventType,
    run_id: str,
    node: str,
    iteration: int,
    invocation_id: str | None,
    payload: dict[str, JsonValue],
) -> RunStreamEvent:
    return RunStreamEvent(
        sequence=sequence,
        timestamp=datetime.now(UTC),
        event_type=event_type,
        run_id=run_id,
        node=node,
        iteration=iteration,
        invocation_id=invocation_id,
        payload=payload,
    )


def write_json_line(event: RunStreamEvent, *, stream: TextIO | None = None) -> None:
    target = sys.stderr if stream is None else stream
    target.write(json.dumps(event.model_dump(mode="json"), separators=(",", ":")) + "\n")
    target.flush()
