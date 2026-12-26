"""Sanitized live-model usage telemetry."""

from typing import Literal

from pydantic import JsonValue

from ctf_harness.contracts.base import Counter, Identifier, Record

type ReasoningEffort = Literal["none", "off", "low", "medium", "high", "xhigh"]


class ModelUsage(Record):
    invocation_id: Identifier
    task_id: Identifier | None
    node: Identifier
    model_id: Identifier
    input_tokens: Counter
    output_tokens: Counter
    total_tokens: Counter
    metadata: dict[str, JsonValue]
