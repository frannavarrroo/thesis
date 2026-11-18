"""Local IN-02 checks before handing a run to an executor."""

import json
import subprocess
import sys
from pathlib import Path
from time import monotonic

from ctf_harness.config import InspectionResult
from ctf_harness.contracts.run import RunInputs, RunState, initial_state


class PreflightError(ValueError):
    """A sanitized local validation diagnostic, containing no rejected pattern."""


def _worker_command() -> list[str]:
    return [sys.executable, "-I", "-S", str(Path(__file__).with_name("_regex_worker.py"))]


def _validate_regex(pattern: str, timeout_seconds: float) -> None:
    payload = json.dumps(pattern).encode("utf-8")
    started = monotonic()
    try:
        with subprocess.Popen(
            _worker_command(),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        ) as process:
            try:
                remaining = max(0.0, timeout_seconds - (monotonic() - started))
                output, _ = process.communicate(input=payload, timeout=remaining)
            finally:
                # Never leave an active worker behind, including on communication failure.
                if process.poll() is None:
                    process.kill()
                process.wait()
            returncode = process.returncode
    except subprocess.TimeoutExpired:
        raise PreflightError("regex_timeout") from None
    except (OSError, subprocess.SubprocessError):
        raise PreflightError("regex_worker_failed") from None
    # Process creation cannot be interrupted on all platforms. Reject late completion too.
    if monotonic() - started > timeout_seconds:
        raise PreflightError("regex_timeout")
    if returncode != 0:
        raise PreflightError("regex_worker_failed")
    if output in {b"regex_invalid\n", b"regex_matches_empty\n"}:
        raise PreflightError(output.decode("ascii").strip())
    if output != b"ok\n":
        raise PreflightError("regex_worker_failed")


def preflight_run(run_id: str, inputs: RunInputs, inspection: InspectionResult) -> RunState:
    """Validate inputs, registered origin, and bounded regex before any runtime call.

    OS process creation and kill/reap overhead may delay return beyond regex_seconds.
    A late result is never accepted. No model, target, or interactive input is used.
    """
    inputs = RunInputs.model_validate(inputs.model_dump())
    state = initial_state(run_id, inputs, inspection)
    _validate_regex(inputs.flag_regex, inspection.configuration.limits.regex_seconds)
    return state
