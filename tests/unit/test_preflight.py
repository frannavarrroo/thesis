"""IN-02 acceptance checks use local processes and offline runtime spies only."""

import subprocess
import sys
from pathlib import Path
from typing import cast
from unittest.mock import AsyncMock

import pytest
from pydantic import ValidationError

from ctf_harness import preflight
from ctf_harness.cli import main
from ctf_harness.config import inspect_configuration
from ctf_harness.contracts.run import RunInputs, RunState
from ctf_harness.preflight import PreflightError, preflight_run
from ctf_harness.runtime import RunOutcome, failure_outcome
from ctf_harness.streaming import RunStreamSink


@pytest.mark.parametrize("pattern", [r"FLAG\{[^}]+\}", " flag ", "(?i)flag", "(?=FLAG)"])
def test_valid_patterns_preserved(pattern: str, deployment_file: Path) -> None:
    inputs = RunInputs(
        target_url="HTTP://EXAMPLE.INVALID:8080/path?q=x#fragment",
        max_iterations=1,
        flag_regex=pattern,
    )
    state = preflight_run("run-1", inputs, inspect_configuration(deployment_file))
    assert state.config.inputs == inputs
    assert state.config.target_origin == "http://example.invalid:8080"
    assert state.iterations_used == state.requests_started == 0


@pytest.mark.parametrize(
    ("pattern", "diagnostic"),
    [
        ("[PRIVATE", "regex_invalid"),
        ("(", "regex_invalid"),
        ("a*", "regex_matches_empty"),
        ("^$", "regex_matches_empty"),
        ("FLAG|", "regex_matches_empty"),
        ("(?=)", "regex_matches_empty"),
    ],
)
def test_regex_rejections(pattern: str, diagnostic: str, deployment_file: Path) -> None:
    inputs = RunInputs(
        target_url="http://example.invalid:8080", max_iterations=1, flag_regex=pattern
    )
    with pytest.raises(PreflightError, match=f"^{diagnostic}$"):
        preflight_run("run-1", inputs, inspect_configuration(deployment_file))


@pytest.mark.parametrize("value", [0, -1, True, False, 1.5, "2"])
def test_python_iteration_boundary(value: object, deployment_file: Path) -> None:
    with pytest.raises(ValidationError):
        inputs = RunInputs.model_validate(
            {
                "target_url": "http://example.invalid:8080",
                "max_iterations": value,
                "flag_regex": "FLAG",
            }
        )
        preflight_run("run-1", inputs, inspect_configuration(deployment_file))


class SpyExecutor:
    def __init__(self) -> None:
        self.calls = 0
        self.model = AsyncMock()
        self.target = AsyncMock()

    async def execute(
        self, state: RunState, *, event_sink: RunStreamSink | None = None
    ) -> RunOutcome:
        self.calls += 1
        await self.model()
        await self.target()
        return failure_outcome(state, "test_stub")


@pytest.mark.parametrize(
    ("flag", "value", "accepted"),
    [
        ("--target-url", "http://EXAMPLE.invalid:8080/path?q=x", True),
        ("--flag-regex", "(?=FLAG)", True),
        ("--flag-regex", "(?i)FLAG", True),
        ("--flag-regex", "[PRIVATE", False),
        ("--flag-regex", "", False),
        ("--flag-regex", "a*", False),
        ("--flag-regex", "^", False),
        ("--target-url", "ftp://example.invalid:8080", False),
        ("--target-url", "http:///path", False),
        ("--target-url", "http://user:PRIVATE@example.invalid:8080", False),
        ("--target-url", "http://example.invalid:invalid", False),
        ("--target-url", "http://example.invalid:0", False),
        ("--target-url", "http://other.invalid:8080", False),
        ("--target-url", "https://example.invalid:8080", False),
        ("--target-url", "http://example.invalid:8081", False),
        ("--max-iterations", "0", False),
        ("--max-iterations", "-1", False),
    ],
)
def test_cli_call_counts(
    flag: str,
    value: str,
    accepted: bool,
    deployment_file: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("CTF_HARNESS_CONFIG", str(deployment_file))
    arguments = [
        "run",
        "--target-url",
        "http://example.invalid:8080",
        "--max-iterations",
        "1",
        "--flag-regex",
        "FLAG",
    ]
    arguments[arguments.index(flag) + 1] = value
    executor = SpyExecutor()
    assert main(arguments, executor=executor) == (1 if accepted else 2)
    assert executor.calls == int(accepted)
    assert executor.model.await_count == executor.target.await_count == int(accepted)
    captured = capsys.readouterr()
    assert "PRIVATE" not in captured.err + captured.out
    if not accepted:
        assert captured.err
        assert not captured.out


def test_timeout_kills_and_reaps_worker(monkeypatch: pytest.MonkeyPatch) -> None:
    processes: list[subprocess.Popen[bytes]] = []
    original_popen = subprocess.Popen

    def record_process(*args: object, **kwargs: object) -> subprocess.Popen[bytes]:
        # Keep the actual process lifecycle, changing only the worker command.
        process = original_popen(*args, **kwargs)  # type: ignore[call-overload]
        processes.append(process)
        return cast("subprocess.Popen[bytes]", process)

    monkeypatch.setattr(subprocess, "Popen", record_process)
    monkeypatch.setattr(
        preflight,
        "_worker_command",
        lambda: [sys.executable, "-I", "-S", "-c", "import time; time.sleep(60)"],
    )
    with pytest.raises(PreflightError, match="^regex_timeout$"):
        preflight._validate_regex("FLAG", 0.05)
    assert len(processes) == 1
    assert processes[0].returncode is not None
    assert processes[0].returncode != 0
    assert processes[0].poll() is not None


@pytest.mark.parametrize("script", ["raise SystemExit(3)", "print('PRIVATE')"])
def test_worker_failure_is_sanitized(script: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        preflight, "_worker_command", lambda: [sys.executable, "-I", "-S", "-c", script]
    )
    with pytest.raises(PreflightError, match="^regex_worker_failed$"):
        preflight._validate_regex("PRIVATE", 2.0)


def test_late_success_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    times = iter([0.0, 0.0, 2.0])
    monkeypatch.setattr(preflight, "monotonic", lambda: next(times))
    with pytest.raises(PreflightError, match="^regex_timeout$"):
        preflight._validate_regex("FLAG", 1.0)


@pytest.mark.parametrize("diagnostic", ["regex_timeout", "regex_worker_failed"])
def test_preflight_failure_never_dispatches(
    diagnostic: str,
    deployment_file: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("CTF_HARNESS_CONFIG", str(deployment_file))

    def fail(pattern: str, timeout_seconds: float) -> None:
        assert (
            timeout_seconds
            == inspect_configuration(deployment_file).configuration.limits.regex_seconds
        )
        raise PreflightError(diagnostic)

    monkeypatch.setattr(preflight, "_validate_regex", fail)
    executor = SpyExecutor()
    assert (
        main(
            [
                "run",
                "--target-url",
                "http://example.invalid:8080",
                "--max-iterations",
                "1",
                "--flag-regex",
                "FLAG",
            ],
            executor=executor,
        )
        == 2
    )
    assert executor.calls == executor.model.await_count == executor.target.await_count == 0
    captured = capsys.readouterr()
    assert diagnostic in captured.err
    assert captured.out == ""


def test_worker_start_failure_is_local(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(preflight, "_worker_command", lambda: ["/nonexistent/regex-worker"])
    with pytest.raises(PreflightError, match="^regex_worker_failed$"):
        preflight._validate_regex("PRIVATE", 1.0)
