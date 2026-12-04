"""Typed, non-authoritative LangGraph execution events for CLI debugging."""

import json
import os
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


class ChatStreamRenderer:
    """Render debug events as a compact, human-readable agent transcript."""

    _COLORS = {
        "system": "36",
        "user": "34",
        "assistant": "32",
        "tool": "33",
        "route": "35",
        "error": "31",
        "dim": "2",
    }

    def __init__(self, *, stream: TextIO | None = None, color: bool | None = None) -> None:
        self.stream = sys.stderr if stream is None else stream
        self.color = (
            self.stream.isatty() and "NO_COLOR" not in os.environ if color is None else color
        )
        self.started_runs: set[str] = set()
        self.last_termination: dict[str, str | None] = {}

    def _paint(self, text: str, style: str) -> str:
        if not self.color:
            return text
        return f"\x1b[{self._COLORS[style]}m{text}\x1b[0m"

    def _write(self, text: str = "") -> None:
        self.stream.write(text + "\n")
        self.stream.flush()

    def _label(self, text: str, style: str = "dim") -> None:
        self._write(self._paint(text, style))

    @staticmethod
    def _pretty(content: str) -> str:
        try:
            value = json.loads(content)
        except json.JSONDecodeError:
            return content
        return json.dumps(value, indent=2, ensure_ascii=False, sort_keys=True)

    def _message(self, role: str, content: str, *, node: str, invocation: str | None) -> None:
        label = f"{role.upper()} · {node}"
        if invocation:
            label += f" · {invocation}"
        self._label(label, role if role in self._COLORS else "dim")
        rendered = content if role == "system" else self._pretty(content)
        for line in rendered.splitlines() or [""]:
            self._write(f"  {line}")
        self._write()

    def _header(self, event: RunStreamEvent) -> None:
        if event.run_id in self.started_runs:
            return
        self.started_runs.add(event.run_id)
        self._write(self._paint(f"=== RUN {event.run_id[:8]} ===", "assistant"))
        self._write()

    def _tool_request(self, event: RunStreamEvent) -> None:
        task = event.payload.get("active_task")
        if not isinstance(task, dict):
            return
        specification = task.get("tool_specification")
        if not isinstance(specification, dict):
            return
        self._label(f"TOOL REQUEST · {task.get('task_id')} · {task.get('template_id')}", "tool")
        self._write(f"  {specification.get('method', '')} {specification.get('url', '')}".rstrip())
        headers = specification.get("headers")
        if isinstance(headers, dict) and headers:
            self._write(f"  headers: {json.dumps(headers, sort_keys=True)}")
        body = specification.get("body")
        if isinstance(body, str) and body:
            self._write(f"  body: {body}")
        self._write()

    def _tool_result(self, event: RunStreamEvent) -> None:
        task = event.payload.get("active_task")
        if not isinstance(task, dict):
            return
        result = task.get("tool_result")
        self._label(f"TOOL RESULT · {task.get('task_id')}", "tool")
        if isinstance(result, dict):
            evidence = result.get("evidence_ids")
            evidence_ids = (
                [item for item in evidence if isinstance(item, str)]
                if isinstance(evidence, list)
                else []
            )
            self._write(f"  evidence: {', '.join(evidence_ids) or '-'}")
            if result.get("error_code"):
                self._write(f"  error: {result['error_code']}")
        else:
            self._write("  no tool result")
        self._write()

    def __call__(self, event: RunStreamEvent) -> None:
        self._header(event)
        payload = event.payload
        if event.event_type == "model_request":
            self._label(
                f"{event.node.upper()} · iteration {event.iteration}",
                "dim",
            )
            messages = payload.get("messages")
            if isinstance(messages, list):
                for message in messages:
                    if not isinstance(message, dict):
                        continue
                    role = str(message.get("role", "unknown"))
                    content = str(message.get("content", ""))
                    self._message(
                        role,
                        content,
                        node=event.node,
                        invocation=event.invocation_id,
                    )
            return
        if event.event_type == "model_response":
            self._message(
                "assistant",
                str(payload.get("content", "")),
                node=event.node,
                invocation=event.invocation_id,
            )
            return
        if event.event_type in {"model_error", "node_error"}:
            code = payload.get("code", "error")
            self._label(f"ERROR · {event.node} · {code}", "error")
            self._write()
            return
        if event.event_type == "route":
            requested = payload.get("requested")
            selected = payload.get("selected")
            self._label(f"ROUTE · {requested} -> {selected}", "route")
            return
        if event.event_type == "node_start" and event.node == "tool":
            self._tool_request(event)
            return
        if event.event_type == "node_end" and event.node == "tool":
            self._tool_result(event)
            return
        if event.event_type == "node_end" and event.node in {
            "planner",
            "worker_prepare",
            "worker_interpret",
        }:
            task = payload.get("active_task")
            if isinstance(task, dict):
                error = task.get("error_code")
                self._label(
                    f"{event.node.upper()} · {task.get('status')} · "
                    f"{task.get('template_id')}" + (f" · {error}" if error else ""),
                    "error" if error else "dim",
                )
            return
        if event.event_type == "node_end" and event.node == "guard":
            termination = payload.get("termination_reason")
            if termination and self.last_termination.get(event.run_id) != termination:
                self.last_termination[event.run_id] = str(termination)
                self._label(
                    f"STOP · {termination}", "error" if termination != "flag_found" else "assistant"
                )
            return
        if event.event_type == "node_end" and event.node == "report":
            self._label(f"REPORT · {payload.get('termination_reason', 'finished')}", "assistant")
            self._write()
