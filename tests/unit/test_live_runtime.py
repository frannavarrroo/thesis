"""Live provider, secret, and Docker lifecycle unit acceptance."""

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest
from langchain_core.messages import AIMessage
from pydantic import BaseModel

from ctf_harness.config import inspect_configuration
from ctf_harness.contracts.evidence import MessageRecord
from ctf_harness.contracts.labs import DockerLabConfiguration
from ctf_harness.contracts.model import ReasoningEffort
from ctf_harness.contracts.tasks import (
    PlannerDecisionOutput,
    WorkerPreparationOutput,
    WorkerResultOutput,
)
from ctf_harness.docker_lab import DockerLabManager
from ctf_harness.live_runtime import role_model_configurations
from ctf_harness.ports import ModelProviderError, ModelRequest
from ctf_harness.providers import openai_compatible
from ctf_harness.providers.openai_compatible import OpenAICompatibleModel
from ctf_harness.secrets import CredentialResolutionError, resolve_credential


class FakeStructuredBound:
    def __init__(self, owner: "FakeChat", schema: type[BaseModel]) -> None:
        self.owner = owner
        self.schema = schema

    async def ainvoke(self, messages: list[Any], *, config: dict[str, Any]) -> dict[str, Any]:
        self.owner.calls.append((messages, config))
        raw = AIMessage(
            content=self.owner.content,
            tool_calls=self.owner.raw_tool_calls,
            usage_metadata={
                "input_tokens": 11,
                "output_tokens": 7,
                "total_tokens": 18,
            },
        )
        if self.owner.force_parse_error:
            return {"raw": raw, "parsed": None, "parsing_error": ValueError("invalid")}
        parsed = self.schema.model_validate_json(self.owner.content)
        return {"raw": raw, "parsed": parsed, "parsing_error": None}


class FakeChat:
    def __init__(
        self,
        *,
        content: str = (
            '{"decision":{"kind":"task_exhausted","reasoning":"Adapter fixture complete.",'
            '"reason":"done"}}'
        ),
        force_parse_error: bool = False,
        raw_tool_calls: list[dict[str, Any]] | None = None,
    ) -> None:
        self.kwargs: dict[str, Any] = {}
        self.content = content
        self.force_parse_error = force_parse_error
        self.raw_tool_calls = raw_tool_calls or []
        self.calls: list[tuple[list[Any], dict[str, Any]]] = []
        self.structured_calls: list[tuple[type[BaseModel], dict[str, Any]]] = []

    def with_structured_output(self, schema: type[BaseModel], **kwargs: Any) -> FakeStructuredBound:
        self.structured_calls.append((schema, kwargs))
        return FakeStructuredBound(self, schema)


class FakeAuthenticationError(Exception):
    pass


class FailingBound:
    async def ainvoke(self, messages: list[Any], *, config: dict[str, Any]) -> dict[str, Any]:
        raise FakeAuthenticationError


class FailingChat:
    def __init__(self, **kwargs: Any) -> None:
        self.kwargs = kwargs

    def with_structured_output(self, schema: type[BaseModel], **kwargs: Any) -> FailingBound:
        return FailingBound()


def model_request(
    schema_id: str,
    max_output_tokens: int = 100,
    reasoning_effort: ReasoningEffort | None = None,
) -> ModelRequest:
    return ModelRequest(
        invocation_id="invocation-1",
        messages=(
            MessageRecord(
                message_id="system",
                role="system",
                content="trusted",
                channel="planner",
                node="planner",
                task_id=None,
                invocation_id="invocation-1",
            ),
            MessageRecord(
                message_id="user",
                role="user",
                content="data",
                channel="planner",
                node="planner",
                task_id=None,
                invocation_id="invocation-1",
            ),
        ),
        output_schema_id=schema_id,
        timeout_seconds=5,
        max_output_tokens=max_output_tokens,
        reasoning_effort=reasoning_effort,
    )


def test_openai_compatible_adapter_translates_and_records_usage(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "SECRET")
    chat = FakeChat()

    def create(**kwargs: Any) -> FakeChat:
        chat.kwargs.update(kwargs)
        return chat

    monkeypatch.setattr(openai_compatible, "ChatOpenAI", create)
    inspection = inspect_configuration(Path("config/deployment.live.example.toml"))
    adapter = OpenAICompatibleModel(
        inspection.configuration.model,
        inspection.configuration.limits,
    )
    request = model_request("PlannerDecision", reasoning_effort="medium")
    response = asyncio.run(adapter.invoke(request))
    assert response.model_id == "gpt-5.4"
    assert response.content == (
        '{"kind":"task_exhausted","reasoning":"Adapter fixture complete.","reason":"done"}'
    )
    assert response.usage["total_tokens"] == 18
    assert chat.kwargs["use_responses_api"] is False
    ((schema, structured_kwargs),) = chat.structured_calls
    assert schema is PlannerDecisionOutput
    assert structured_kwargs == {
        "method": "function_calling",
        "strict": False,
        "include_raw": True,
        "max_tokens": 100,
        "reasoning_effort": "medium",
    }
    assert chat.calls[0][1] == {"timeout": 5}
    assert "SECRET" not in request.model_dump_json()


@pytest.mark.parametrize(
    ("schema_id", "content", "expected_schema"),
    [
        (
            "PlannerDecision",
            '{"decision":{"kind":"task_exhausted","reasoning":"done","reason":"done"}}',
            PlannerDecisionOutput,
        ),
        (
            "WorkerPreparation",
            '{"task_id":"task-1","tool":{"kind":"http","method":"GET",'
            '"url":"http://example.invalid","headers":[],"body":null,"steps":[]}}',
            WorkerPreparationOutput,
        ),
        (
            "WorkerResult",
            '{"observation_spans":[],"task_id":"task-1","assessment":"negative",'
            '"evidence_basis":"no_change","evidence_ids":[],"explanation":"none"}',
            WorkerResultOutput,
        ),
    ],
)
def test_structured_output_uses_stage_schema(
    monkeypatch: pytest.MonkeyPatch,
    schema_id: str,
    content: str,
    expected_schema: type[BaseModel],
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "SECRET")
    chat = FakeChat(content=content)
    monkeypatch.setattr(openai_compatible, "ChatOpenAI", lambda **kwargs: chat)
    inspection = inspect_configuration(Path("config/deployment.live.example.toml"))
    adapter = OpenAICompatibleModel(
        inspection.configuration.model,
        inspection.configuration.limits,
    )
    effort: ReasoningEffort | None = "medium" if schema_id == "PlannerDecision" else None
    response = asyncio.run(adapter.invoke(model_request(schema_id, reasoning_effort=effort)))
    parsed = expected_schema.model_validate_json(content)
    if isinstance(parsed, PlannerDecisionOutput):
        expected = parsed.decision.model_dump(mode="json")
    elif isinstance(parsed, WorkerPreparationOutput):
        expected = parsed.to_preparation().model_dump(mode="json")
    elif isinstance(parsed, WorkerResultOutput):
        expected = parsed.to_result().model_dump(mode="json")
    else:
        raise AssertionError("unexpected structured output type")
    assert json.loads(response.content) == expected
    assert chat.structured_calls[0][0] is expected_schema
    if effort is None:
        assert "reasoning_effort" not in chat.structured_calls[0][1]
        assert "extra_body" not in chat.structured_calls[0][1]
        assert chat.structured_calls[0][1]["strict"] is True
    else:
        assert chat.structured_calls[0][1]["reasoning_effort"] == effort
        assert "extra_body" not in chat.structured_calls[0][1]
        assert chat.structured_calls[0][1]["strict"] is False


def test_planner_reasoning_effort_override_is_forwarded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "SECRET")
    chat = FakeChat()
    monkeypatch.setattr(openai_compatible, "ChatOpenAI", lambda **kwargs: chat)
    inspection = inspect_configuration(Path("config/deployment.live.example.toml"))
    adapter = OpenAICompatibleModel(
        inspection.configuration.model,
        inspection.configuration.limits,
    )
    asyncio.run(adapter.invoke(model_request("PlannerDecision", reasoning_effort="high")))
    assert chat.structured_calls[0][1]["reasoning_effort"] == "high"
    assert "extra_body" not in chat.structured_calls[0][1]


def test_worker_reasoning_effort_uses_chat_completions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "SECRET")
    chat = FakeChat(
        content=(
            '{"task_id":"task-1","tool":{"kind":"http","method":"GET",'
            '"url":"http://example.invalid","headers":[],"body":null,"steps":[]}}'
        )
    )
    monkeypatch.setattr(openai_compatible, "ChatOpenAI", lambda **kwargs: chat)
    inspection = inspect_configuration(Path("config/deployment.live.example.toml"))
    adapter = OpenAICompatibleModel(
        inspection.configuration.model,
        inspection.configuration.limits,
    )
    asyncio.run(adapter.invoke(model_request("WorkerPreparation", reasoning_effort="low")))
    ((schema, structured_kwargs),) = chat.structured_calls
    assert schema is WorkerPreparationOutput
    assert structured_kwargs["reasoning_effort"] == "low"
    assert structured_kwargs["strict"] is True
    assert "extra_body" not in structured_kwargs


@pytest.mark.parametrize("effort", ["off", "low", "high", "xhigh"])
def test_qwen_reasoning_effort_uses_chat_template_control(
    monkeypatch: pytest.MonkeyPatch, effort: ReasoningEffort
) -> None:
    monkeypatch.setenv("CCAD_API_KEY", "SECRET")
    chat = FakeChat()
    monkeypatch.setattr(
        openai_compatible,
        "ChatOpenAI",
        lambda **kwargs: chat.kwargs.update(kwargs) or chat,
    )
    inspection = inspect_configuration(Path("config/deployment.ccad.example.toml"))
    adapter = OpenAICompatibleModel(
        inspection.configuration.model,
        inspection.configuration.limits,
    )
    asyncio.run(adapter.invoke(model_request("PlannerDecision", reasoning_effort=effort)))
    ((_, structured_kwargs),) = chat.structured_calls
    assert structured_kwargs["extra_body"] == {"chat_template_kwargs": {"reasoning_effort": effort}}
    assert "reasoning_effort" not in structured_kwargs
    assert chat.kwargs["use_responses_api"] is False


def test_qwen_profile_omits_reasoning_control_when_effort_is_none(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CCAD_API_KEY", "SECRET")
    chat = FakeChat()
    monkeypatch.setattr(openai_compatible, "ChatOpenAI", lambda **kwargs: chat)
    inspection = inspect_configuration(Path("config/deployment.ccad.example.toml"))
    adapter = OpenAICompatibleModel(
        inspection.configuration.model,
        inspection.configuration.limits,
    )
    asyncio.run(adapter.invoke(model_request("PlannerDecision")))
    ((_, structured_kwargs),) = chat.structured_calls
    assert "extra_body" not in structured_kwargs
    assert "reasoning_effort" not in structured_kwargs


def test_structured_output_parse_failure_preserves_raw_tool_arguments(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "SECRET")
    arguments = {
        "task_id": "task-6",
        "assessment": "negative",
        "evidence_basis": "no_change",
        "evidence_ids": [],
        "explanation": "none",
        "observation_spans": [935, 986],
    }
    fake = FakeChat(
        content="",
        force_parse_error=True,
        raw_tool_calls=[
            {
                "name": "WorkerResult",
                "args": arguments,
                "id": "call-1",
                "type": "tool_call",
            }
        ],
    )
    monkeypatch.setattr(openai_compatible, "ChatOpenAI", lambda **kwargs: fake)
    inspection = inspect_configuration(Path("config/deployment.live.example.toml"))
    adapter = OpenAICompatibleModel(
        inspection.configuration.model,
        inspection.configuration.limits,
    )
    response = asyncio.run(adapter.invoke(model_request("WorkerResult")))
    assert json.loads(response.content) == arguments
    assert response.usage["total_tokens"] == 18


def test_unknown_output_schema_is_sanitized(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "SECRET")
    fake = FakeChat()
    monkeypatch.setattr(openai_compatible, "ChatOpenAI", lambda **kwargs: fake)
    inspection = inspect_configuration(Path("config/deployment.live.example.toml"))
    adapter = OpenAICompatibleModel(
        inspection.configuration.model,
        inspection.configuration.limits,
    )
    with pytest.raises(ModelProviderError, match="model_output_schema_unknown"):
        asyncio.run(adapter.invoke(model_request("UnknownOutput")))
    assert not fake.calls


def test_openai_compatible_adapter_sanitizes_authentication_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "SECRET")
    monkeypatch.setattr(openai_compatible, "ChatOpenAI", FailingChat)
    monkeypatch.setattr(
        openai_compatible,
        "AuthenticationError",
        FakeAuthenticationError,
    )
    inspection = inspect_configuration(Path("config/deployment.live.example.toml"))
    adapter = OpenAICompatibleModel(
        inspection.configuration.model,
        inspection.configuration.limits,
    )
    with pytest.raises(ModelProviderError, match="model_authentication_failed"):
        asyncio.run(adapter.invoke(model_request("PlannerDecision")))


def test_credential_reference_requires_environment_value(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CTF_TEST_KEY", "value")
    assert resolve_credential("env:CTF_TEST_KEY") == "value"
    with pytest.raises(CredentialResolutionError, match="credential_unavailable"):
        resolve_credential("env:CTF_MISSING_KEY")
    with pytest.raises(CredentialResolutionError, match="credential_reference_invalid"):
        resolve_credential("file:/private")


class RecordingManager(DockerLabManager):
    def __init__(self) -> None:
        super().__init__(
            configuration=DockerLabConfiguration(
                compose_file="compose.yml",
                project_prefix="fixture",
                services=("web",),
                health_path="/",
                startup_seconds=5,
            ),
            compose_file=Path("/tmp/compose.yml"),
            run_id="run-1",
        )
        self.calls: list[list[str]] = []

    async def _run(self, arguments: list[str], *, timeout: float) -> None:
        self.calls.append(arguments)


def test_docker_reset_is_down_then_wait_up() -> None:
    manager = RecordingManager()
    asyncio.run(manager.reset())
    assert manager.calls == [
        ["down", "--volumes", "--remove-orphans"],
        ["up", "--detach", "--build", "--wait"],
    ]
    assert manager.project.startswith("fixture-")


def test_live_example_is_structurally_available(deployment_file: Path) -> None:
    inspection = inspect_configuration(deployment_file.parent / "deployment.live.example.toml")
    assert inspection.live_execution_available
    assert len(inspection.labs) == 4
    assert all(lab.docker is not None for lab in inspection.labs)


def test_live_roles_use_separate_planner_and_worker_models(deployment_file: Path) -> None:
    inspection = inspect_configuration(deployment_file.parent / "deployment.live.example.toml")
    planner, worker = role_model_configurations(inspection.configuration.model)
    assert planner.model_id == "gpt-5.4"
    assert planner.planner_reasoning_effort == "high"
    assert planner.worker_reasoning_effort == "low"
    assert worker.model_id == "gpt-5.4"
    assert worker.effective_worker_model_id == "gpt-5.4"
    assert worker.worker_reasoning_effort == "low"
