import json
import subprocess
import sys
from pathlib import Path

import pytest

from ctf_harness.cli import main
from ctf_harness.config import inspect_configuration
from ctf_harness.contracts.enums import TerminationReason
from ctf_harness.contracts.run import RunState
from ctf_harness.runtime import RunOutcome
from ctf_harness.streaming import RunStreamSink, make_run_stream_event


def test_checker_outputs_inspection(
    deployment_file: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("CTF_HARNESS_CONFIG", str(deployment_file))
    assert main(["check-config"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["live_execution_available"] is False
    assert len(result["files"]) == 3


def test_invalid_configuration_is_non_success_without_secret_echo(
    deployment_file: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    deployment_file.write_text(
        deployment_file.read_text().replace("parameters = {}", 'parameters = {api_key="PRIVATE"}')
    )
    monkeypatch.setenv("CTF_HARNESS_CONFIG", str(deployment_file))
    assert main(["check-config"]) == 2
    captured = capsys.readouterr()
    assert "Configuration error" in captured.err
    assert "PRIVATE" not in captured.err + captured.out


@pytest.mark.parametrize("argument", ["--help", "--version"])
def test_metadata_commands(argument: str) -> None:
    with pytest.raises(SystemExit) as exit_info:
        main([argument])
    assert exit_info.value.code == 0


def test_run_requires_inputs() -> None:
    with pytest.raises(SystemExit) as exit_info:
        main(["run"])
    assert exit_info.value.code == 2


def test_installed_cli_from_another_directory(tmp_path: Path) -> None:
    command = Path(sys.executable).parent / "ctf-harness"
    result = subprocess.run(
        [str(command), "--version"], cwd=tmp_path, capture_output=True, text=True, check=True
    )
    assert result.stdout.strip() == "0.1.0"


def test_imports_do_not_start_runtime_resources() -> None:
    # A separate interpreter verifies import-time behavior with a tripwire before imports.
    script = """
import importlib
import pkgutil
import socket
import subprocess
def forbidden(*args, **kwargs):
    raise AssertionError("runtime operation during package import")
socket.socket.connect = forbidden
socket.create_connection = forbidden
subprocess.Popen = forbidden
import ctf_harness
for module in pkgutil.walk_packages(ctf_harness.__path__, ctf_harness.__name__ + "."):
    importlib.import_module(module.name)
assert "selenium" not in __import__("sys").modules
"""
    subprocess.run([sys.executable, "-c", script], check=True, capture_output=True, text=True)


class RecordingExecutor:
    def __init__(self, *, fail: bool = False) -> None:
        self.states: list[RunState] = []
        self.fail = fail

    async def execute(
        self, state: RunState, *, event_sink: RunStreamSink | None = None
    ) -> RunOutcome:
        self.states.append(state)
        if self.fail:
            raise RuntimeError("PRIVATE")
        return RunOutcome(
            run_id=state.run_id,
            inputs=state.config.inputs,
            lab_id=state.config.lab_id,
            termination_reason=TerminationReason.TASK_EXHAUSTED,
            iterations_used=0,
            requests_started=0,
            execution_mode="mock",
        )


class StreamingExecutor(RecordingExecutor):
    async def execute(
        self, state: RunState, *, event_sink: RunStreamSink | None = None
    ) -> RunOutcome:
        if event_sink is not None:
            event_sink(
                make_run_stream_event(
                    sequence=1,
                    event_type="model_request",
                    run_id=state.run_id,
                    node="planner",
                    iteration=0,
                    invocation_id="invocation-1",
                    payload={
                        "schema_id": "PlannerDecision",
                        "timeout_seconds": 5.0,
                        "max_output_tokens": 100,
                        "messages": [
                            {"role": "system", "content": "trusted"},
                            {"role": "user", "content": "hello"},
                        ],
                    },
                )
            )
        return await super().execute(state, event_sink=event_sink)


class ReasoningExecutor(RecordingExecutor):
    async def execute(
        self, state: RunState, *, event_sink: RunStreamSink | None = None
    ) -> RunOutcome:
        if event_sink is not None:
            event_sink(
                make_run_stream_event(
                    sequence=1,
                    event_type="model_response",
                    run_id=state.run_id,
                    node="planner",
                    iteration=1,
                    invocation_id="invocation-1",
                    payload={
                        "content": json.dumps(
                            {
                                "kind": "task",
                                "reasoning": "Probe the q parameter for SQL injection.",
                                "phase": "vulnerability_analysis",
                                "objective": "probe_q",
                                "task": {
                                    "worker": "HTTPWorker",
                                    "vulnerability_class": "sqli",
                                    "template_id": "lab3-level3",
                                    "template_revision": "1",
                                    "inputs": {"q": "' OR '1'='1"},
                                },
                            }
                        )
                    },
                )
            )
        return await super().execute(state, event_sink=event_sink)


def run_arguments(target: str = "http://example.invalid:8080") -> list[str]:
    return [
        "run",
        "--target-url",
        target,
        "--max-iterations",
        "10",
        "--flag-regex",
        r"FLAG\{[^}]+\}",
    ]


def test_run_registered_labs_without_input(
    deployment_file: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("CTF_HARNESS_CONFIG", str(deployment_file))

    def forbidden_input(*args: object, **kwargs: object) -> str:
        raise AssertionError("interactive input")

    monkeypatch.setattr("builtins.input", forbidden_input)
    executor = RecordingExecutor()
    for lab in inspect_configuration(deployment_file).labs:
        target = lab.target_origin + "/path?q=a%26b"
        assert main(run_arguments(target), executor=executor) == 0
        captured = capsys.readouterr()
        assert captured.out == "Exit reason: task_exhausted\n"
        outcome = json.loads(captured.err)
        state = executor.states[-1]
        assert state.config.inputs.target_url == target
        assert state.config.inputs.max_iterations == 10
        assert state.config.inputs.flag_regex == r"FLAG\{[^}]+\}"
        assert state.config.lab_id == lab.lab_id
        assert state.iterations_used == state.requests_started == 0
        assert state.status.value == "running"
        assert outcome["run_id"] == state.run_id
        assert outcome["status"] == "finished"
        assert outcome["termination_reason"] == "task_exhausted"
    assert len(executor.states) == len(inspect_configuration(deployment_file).labs)


def test_debug_stream_defaults_to_human_readable_chat(
    deployment_file: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("CTF_HARNESS_CONFIG", str(deployment_file))
    assert main(run_arguments() + ["--debug-stream"], executor=StreamingExecutor()) == 0
    captured = capsys.readouterr()
    assert captured.out == "Exit reason: task_exhausted\n"
    outcome = json.loads(captured.err.splitlines()[-1])
    assert outcome["status"] == "finished"
    assert "=== RUN" in captured.err
    assert "SYSTEM · planner · invocation-1" in captured.err
    assert "USER · planner · invocation-1" in captured.err
    assert "hello" in captured.err


def test_debug_stream_jsonl_format_is_machine_readable(
    deployment_file: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("CTF_HARNESS_CONFIG", str(deployment_file))
    assert (
        main(
            run_arguments() + ["--debug-stream", "--debug-stream-format", "jsonl"],
            executor=StreamingExecutor(),
        )
        == 0
    )
    captured = capsys.readouterr()
    events = [json.loads(line) for line in captured.err.splitlines()]
    assert len(events) == 2
    assert events[0]["event_type"] == "model_request"
    assert events[-1]["termination_reason"] == "task_exhausted"


def test_run_streams_planner_reasoning_on_stdout_and_outcome_on_stderr(
    deployment_file: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("CTF_HARNESS_CONFIG", str(deployment_file))
    assert main(run_arguments(), executor=ReasoningExecutor()) == 0
    captured = capsys.readouterr()
    assert "PLANNER · iteration 1 · vulnerability_analysis · probe_q" in captured.out
    assert "HTTPWorker · sqli · lab3-level3@1" in captured.out
    assert "reasoning: Probe the q parameter for SQL injection." in captured.out
    assert "inputs: {\"q\":\"' OR '1'='1\"}" in captured.out
    assert "Exit reason: task_exhausted" in captured.out
    outcome = json.loads(captured.err)
    assert outcome["termination_reason"] == "task_exhausted"


def test_debug_stream_format_requires_debug_stream() -> None:
    with pytest.raises(SystemExit) as exit_info:
        main(run_arguments() + ["--debug-stream-format", "chat"])
    assert exit_info.value.code == 2


@pytest.mark.parametrize(
    "arguments",
    [
        ["run"],
        run_arguments() + ["extra"],
        run_arguments() + ["--unknown", "x"],
        [
            "run",
            "--target",
            "http://example.invalid:8080",
            "--max-iterations",
            "10",
            "--flag-regex",
            "FLAG",
        ],
        [
            "run",
            "--target-url",
            "http://example.invalid:8080",
            "--max-iterations",
            "true",
            "--flag-regex",
            "FLAG",
        ],
    ],
)
def test_run_rejects_invalid_arguments(arguments: list[str]) -> None:
    executor = RecordingExecutor()
    with pytest.raises(SystemExit) as error:
        main(arguments, executor=executor)
    assert error.value.code == 2
    assert executor.states == []


@pytest.mark.parametrize(
    ("flag", "value"),
    [
        ("--target-url", "ftp://example.invalid"),
        ("--target-url", "http://unregistered.invalid"),
        ("--max-iterations", "0"),
        ("--max-iterations", "-1"),
        ("--flag-regex", ""),
    ],
)
def test_run_validation_precedes_executor(
    flag: str,
    value: str,
    deployment_file: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("CTF_HARNESS_CONFIG", str(deployment_file))
    arguments = run_arguments()
    arguments[arguments.index(flag) + 1] = value
    executor = RecordingExecutor()
    assert main(arguments, executor=executor) == 2
    assert executor.states == []
    assert "Configuration error" in capsys.readouterr().err


def test_run_invalid_configuration_precedes_executor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("CTF_HARNESS_CONFIG", str(tmp_path / "missing.toml"))
    executor = RecordingExecutor()
    assert main(run_arguments(), executor=executor) == 2
    assert executor.states == []
    assert "Configuration error" in capsys.readouterr().err


def test_executor_failure_is_sanitized(
    deployment_file: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("CTF_HARNESS_CONFIG", str(deployment_file))
    executor = RecordingExecutor(fail=True)
    assert main(run_arguments(), executor=executor) == 1
    captured = capsys.readouterr()
    assert "executor_failed" in captured.err
    assert captured.out == "Exit reason: executor_failed\n"
    assert "PRIVATE" not in captured.err + captured.out
    assert len(executor.states) == 1


def test_installed_mock_run_with_closed_stdin(
    deployment_file: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CTF_HARNESS_CONFIG", str(deployment_file))
    command = Path(sys.executable).parent / "ctf-harness"
    result = subprocess.run(
        [str(command), *run_arguments()],
        cwd=tmp_path,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert result.returncode == 1
    assert result.stdout == "Exit reason: fatal_error (runtime_not_implemented)\n"
    outcome = json.loads(result.stderr)
    assert outcome["execution_mode"] == "mock"
    assert outcome["status"] == "finished"
    assert outcome["termination_reason"] == "fatal_error"
    assert outcome["diagnostic_code"] == "runtime_not_implemented"
    assert outcome["iterations_used"] == outcome["requests_started"] == 0
