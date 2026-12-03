"""Ordered offline tool responses; no target requests or evidence capture."""

from collections import deque
from collections.abc import Iterable

from ctf_harness.contracts.session import SessionContextSnapshot
from ctf_harness.contracts.tasks import ToolResult
from ctf_harness.ports import ToolCapturePort, ToolExecution
from ctf_harness.sessions import empty_session_context


class ScriptedTool:
    def __init__(self, responses: Iterable[ToolResult]) -> None:
        self._responses = deque(responses)
        self._calls: list[ToolExecution] = []
        self.close_calls = 0

    @property
    def calls(self) -> tuple[ToolExecution, ...]:
        return tuple(self._calls)

    async def execute(self, execution: ToolExecution, *, capture: ToolCapturePort) -> ToolResult:
        self._calls.append(execution.model_copy(deep=True))
        if not self._responses:
            raise RuntimeError("scripted tool responses exhausted")
        return self._responses.popleft().model_copy(deep=True)

    def abort(self) -> None:
        pass

    def session_context(self, session_context_id: str) -> SessionContextSnapshot:
        return empty_session_context(session_context_id)

    async def close(self) -> None:
        self.close_calls += 1
