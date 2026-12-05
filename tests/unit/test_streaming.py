"""Human-readable debug event rendering."""

import io

import pytest
from pydantic import JsonValue

from ctf_harness.streaming import (
    ChatStreamRenderer,
    RunStreamEvent,
    RunStreamEventType,
    make_run_stream_event,
)


class TTYBuffer(io.StringIO):
    def isatty(self) -> bool:
        return True


def event(
    sequence: int,
    event_type: RunStreamEventType,
    node: str,
    payload: dict[str, JsonValue],
    *,
    invocation_id: str | None = None,
) -> RunStreamEvent:
    return make_run_stream_event(
        sequence=sequence,
        event_type=event_type,
        run_id="run-123456789",
        node=node,
        iteration=1,
        invocation_id=invocation_id,
        payload=payload,
    )


def test_chat_renderer_shows_messages_and_compact_tool_status() -> None:
    output = io.StringIO()
    renderer = ChatStreamRenderer(stream=output, color=False)
    renderer(
        event(
            1,
            "model_request",
            "planner",
            {
                "messages": [
                    {"role": "system", "content": "trusted instructions"},
                    {
                        "role": "user",
                        "content": '{"target":"/admin/","templates":["read","login"]}',
                    },
                ]
            },
            invocation_id="invocation-1",
        )
    )
    renderer(
        event(
            2,
            "model_response",
            "planner",
            {
                "content": (
                    '{"kind":"task","reasoning":"Use the login template.",'
                    '"task":{"template_id":"login",'
                    '"inputs":{"username":"admin\' -- -"}}}'
                )
            },
            invocation_id="invocation-1",
        )
    )
    renderer(
        event(
            3,
            "node_start",
            "tool",
            {
                "active_task": {
                    "task_id": "task-2",
                    "template_id": "login",
                    "tool_specification": {
                        "method": "POST",
                        "url": "http://lab/hms/admin/index.php",
                        "headers": {"Content-Type": "application/x-www-form-urlencoded"},
                        "body": "username=admin%27&password=x",
                    },
                }
            },
        )
    )
    renderer(
        event(
            4,
            "node_end",
            "tool",
            {
                "active_task": {
                    "task_id": "task-2",
                    "tool_result": {
                        "evidence_ids": ["response-1", "session-1"],
                        "error_code": None,
                    },
                }
            },
        )
    )
    rendered = output.getvalue()
    assert "=== RUN run-1234 ===" in rendered
    assert "SYSTEM · planner · invocation-1" in rendered
    assert "trusted instructions" in rendered
    assert "USER · planner · invocation-1" in rendered
    assert '  "target": "/admin/"' in rendered
    assert "ASSISTANT · planner · invocation-1" in rendered
    assert '"template_id": "login"' in rendered
    assert "TOOL REQUEST · task-2 · login" in rendered
    assert "POST http://lab/hms/admin/index.php" in rendered
    assert "body: username=admin%27&password=x" in rendered
    assert "TOOL RESULT · task-2" in rendered
    assert "evidence: response-1, session-1" in rendered


def test_chat_renderer_colors_tty_and_honors_no_color(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("NO_COLOR", raising=False)
    tty = TTYBuffer()
    ChatStreamRenderer(stream=tty)(
        event(1, "route", "route", {"requested": "planner", "selected": "planner"})
    )
    assert "\x1b[35m" in tty.getvalue()

    monkeypatch.setenv("NO_COLOR", "1")
    plain = TTYBuffer()
    ChatStreamRenderer(stream=plain)(
        event(1, "route", "route", {"requested": "planner", "selected": "planner"})
    )
    assert "\x1b[" not in plain.getvalue()
