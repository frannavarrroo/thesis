"""A deterministic model double driven by the caller's supplied responses."""

from collections import deque
from collections.abc import Iterable

from ctf_harness.ports import ModelRequest, ModelResponse


class ScriptExhaustedError(RuntimeError):
    """The test requested more model invocations than it supplied responses."""


class ScriptedModel:
    def __init__(self, responses: Iterable[ModelResponse]) -> None:
        self._responses = deque(responses)
        self._calls: list[ModelRequest] = []

    @property
    def calls(self) -> tuple[ModelRequest, ...]:
        return tuple(self._calls)

    async def invoke(self, request: ModelRequest) -> ModelResponse:
        self._calls.append(request.model_copy(deep=True))
        if not self._responses:
            raise ScriptExhaustedError("scripted model responses exhausted")
        return self._responses.popleft().model_copy(deep=True)
