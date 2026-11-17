import asyncio

import pytest

from ctf_harness.ports import ModelPort, ModelRequest, ModelResponse
from ctf_harness.testing.scripted_model import ScriptedModel, ScriptExhaustedError


def test_scripted_order_call_recording_and_exhaustion() -> None:
    request = ModelRequest(
        invocation_id="invoke-1",
        messages=(),
        output_schema_id="planner-v1",
        timeout_seconds=1,
        max_output_tokens=100,
    )
    model = ScriptedModel(
        [
            ModelResponse(content="first", model_id="stub", usage={}),
            ModelResponse(content="second", model_id="stub", usage={}),
        ]
    )
    port: ModelPort = model
    assert asyncio.run(port.invoke(request)).content == "first"
    assert asyncio.run(port.invoke(request)).content == "second"
    with pytest.raises(ScriptExhaustedError, match="exhausted"):
        asyncio.run(port.invoke(request))
    assert model.calls == (request, request, request)
    assert model.calls[0] is not request
