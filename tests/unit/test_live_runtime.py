"""Live provider, secret, and Docker lifecycle unit acceptance."""

import asyncio
from pathlib import Path
from typing import Any

import pytest

from ctf_harness.config import inspect_configuration
from ctf_harness.contracts.evidence import MessageRecord
from ctf_harness.contracts.labs import DockerLabConfiguration
from ctf_harness.docker_lab import DockerLabManager
from ctf_harness.ports import ModelProviderError, ModelRequest
from ctf_harness.providers import openai_compatible
from ctf_harness.providers.openai_compatible import OpenAICompatibleModel
from ctf_harness.secrets import CredentialResolutionError, resolve_credential


class FakeResponse:
    content = '{"kind":"task_exhausted","reasoning":"Adapter fixture complete.","reason":"done"}'
    usage_metadata = {
        "input_tokens": 11,
        "output_tokens": 7,
        "total_tokens": 18,
    }


class FakeBound:
    def __init__(self, owner: "FakeChat") -> None:
        self.owner = owner

    async def ainvoke(self, messages: list[Any], *, config: dict[str, Any]) -> FakeResponse:
        self.owner.calls.append((messages, config))
        return FakeResponse()


class FakeChat:
    def __init__(self, **kwargs: Any) -> None:
        self.kwargs = kwargs
        self.calls: list[tuple[list[Any], dict[str, Any]]] = []

    def bind(self, **kwargs: Any) -> FakeBound:
        self.bound = kwargs
        return FakeBound(self)


class FakeAuthenticationError(Exception):
    pass


class FailingBound:
    async def ainvoke(self, messages: list[Any], *, config: dict[str, Any]) -> FakeResponse:
        raise FakeAuthenticationError


class FailingChat:
    def __init__(self, **kwargs: Any) -> None:
        self.kwargs = kwargs

    def bind(self, **kwargs: Any) -> FailingBound:
        return FailingBound()


def test_openai_compatible_adapter_translates_and_records_usage(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "SECRET")
    fake = FakeChat()

    def create(**kwargs: Any) -> FakeChat:
        fake.kwargs.update(kwargs)
        return fake

    monkeypatch.setattr(openai_compatible, "ChatOpenAI", create)
    inspection = inspect_configuration(Path("config/deployment.live.example.toml"))
    adapter = OpenAICompatibleModel(
        inspection.configuration.model,
        inspection.configuration.limits,
    )
    request = ModelRequest(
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
        output_schema_id="PlannerDecision",
        timeout_seconds=5,
        max_output_tokens=100,
    )
    response = asyncio.run(adapter.invoke(request))
    assert response.model_id == "gpt-5.4"
    assert response.usage["total_tokens"] == 18
    assert fake.kwargs["max_retries"] == 0
    assert fake.kwargs["model_kwargs"]["response_format"] == {"type": "json_object"}
    assert fake.calls[0][1] == {"timeout": 5}
    assert "SECRET" not in request.model_dump_json()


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
    request = ModelRequest(
        invocation_id="invocation-1",
        messages=(),
        output_schema_id="PlannerDecision",
        timeout_seconds=5,
        max_output_tokens=100,
    )
    with pytest.raises(ModelProviderError, match="model_authentication_failed"):
        asyncio.run(adapter.invoke(request))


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
    assert len(inspection.labs) == 2
    assert all(lab.docker is not None for lab in inspection.labs)
