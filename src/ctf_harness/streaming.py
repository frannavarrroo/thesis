"""Typed, non-authoritative LangGraph execution events for CLI debugging."""

import json
import os
import sys
import threading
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


class PlannerUIStreamRenderer:
    """Stream planner reasoning plus a compact decision summary to stdout."""

    _WORKING_FRAMES = ("Working", "Working.", "Working..", "Working...")
    _COLORS = {
        "assistant": "32",
        "dim": "2",
        "error": "31",
    }

    def __init__(
        self,
        *,
        stream: TextIO | None = None,
        color: bool | None = None,
        animate: bool | None = None,
        interval_seconds: float = 0.5,
    ) -> None:
        self.stream = sys.stdout if stream is None else stream
        self.color = (
            self.stream.isatty() and "NO_COLOR" not in os.environ if color is None else color
        )
        self.animate = self.stream.isatty() if animate is None else animate
        self.interval_seconds = interval_seconds
        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._finished = False
        self._working_index = 0
        self._animation_line_visible = False

    def _paint(self, text: str, style: str) -> str:
        if not self.color:
            return text
        return f"\x1b[{self._COLORS[style]}m{text}\x1b[0m"

    def _write(self, text: str = "") -> None:
        try:
            self.stream.write(text + "\n")
            self.stream.flush()
        except (OSError, ValueError):
            self.animate = False

    def _clear_animation_line(self) -> None:
        if not self._animation_line_visible:
            return
        try:
            self.stream.write("\r" + " " * max(map(len, self._WORKING_FRAMES)) + "\r")
            self.stream.flush()
        except (OSError, ValueError):
            self.animate = False
        finally:
            self._animation_line_visible = False

    def _animate(self) -> None:
        index = self._working_index
        while not self._stop_event.is_set():
            frame = self._WORKING_FRAMES[index % len(self._WORKING_FRAMES)]
            with self._lock:
                if self._stop_event.is_set():
                    break
                try:
                    self.stream.write("\r" + frame.ljust(max(map(len, self._WORKING_FRAMES))))
                    self.stream.flush()
                    self._animation_line_visible = True
                except (OSError, ValueError):
                    self.animate = False
                    self._stop_event.set()
                    break
            index += 1
            if self._stop_event.wait(self.interval_seconds):
                break
        self._working_index = index

    def start(self) -> None:
        with self._lock:
            if (
                not self.animate
                or self._finished
                or (self._thread is not None and self._thread.is_alive())
            ):
                return
            self._stop_event.clear()
            self._thread = threading.Thread(
                target=self._animate,
                name="planner-ui-working",
                daemon=True,
            )
            self._thread.start()

    def stop_animation(self) -> None:
        with self._lock:
            self._stop_event.set()
            thread = self._thread
            self._thread = None
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=max(1.0, self.interval_seconds * 2))
        with self._lock:
            self._clear_animation_line()

    def finish(self, reason: str, diagnostic_code: str | None = None) -> None:
        with self._lock:
            if self._finished:
                return
            self._finished = True
        self.stop_animation()
        text = f"Exit reason: {reason}"
        if diagnostic_code:
            text += f" ({diagnostic_code})"
        with self._lock:
            self._write(self._paint(text, "assistant" if reason == "flag_found" else "error"))

    def __call__(self, event: RunStreamEvent) -> None:
        if event.event_type != "model_response" or event.node != "planner":
            return
        content = event.payload.get("content")
        if not isinstance(content, str):
            return
        try:
            decision = json.loads(content)
        except json.JSONDecodeError:
            return
        if not isinstance(decision, dict):
            return
        reasoning = decision.get("reasoning")
        if not isinstance(reasoning, str):
            return
        kind = decision.get("kind")
        if kind == "task":
            task = decision.get("task")
            if not isinstance(task, dict):
                return
            self.stop_animation()
            self._write(
                self._paint(
                    f"PLANNER · iteration {event.iteration} · "
                    f"{decision.get('phase', '')} · {decision.get('objective', '')}",
                    "assistant",
                )
            )
            self._write(
                self._paint(
                    f"{task.get('worker', '')} · {task.get('vulnerability_class', '')} · "
                    f"{task.get('template_id', '')}@{task.get('template_revision', '')}",
                    "dim",
                )
            )
            inputs = task.get("inputs")
            if isinstance(inputs, dict) and inputs:
                self._write(
                    "inputs: "
                    + json.dumps(inputs, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
                )
            self._write(f"reasoning: {reasoning}")
            self._write()
            self.start()
            return
        if kind == "task_exhausted":
            self.stop_animation()
            self._write(
                self._paint(
                    f"PLANNER · iteration {event.iteration} · task_exhausted · "
                    f"{decision.get('reason', '')}",
                    "assistant",
                )
            )
            self._write(f"reasoning: {reasoning}")
            self._write()
            self.start()
