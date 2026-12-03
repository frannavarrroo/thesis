"""RP-01 deterministic terminal report contract."""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from ctf_harness.config import inspect_configuration
from ctf_harness.contracts.enums import Phase, RunStatus, TerminationReason
from ctf_harness.contracts.evidence import ExecutionEvent
from ctf_harness.contracts.report import RunReport
from ctf_harness.contracts.run import RunInputs, RunState, initial_state
from ctf_harness.reporting import build_run_report, configuration_id


def terminal_state(deployment_file: Path, reason: TerminationReason) -> RunState:
    state = initial_state(
        "run-report",
        RunInputs(
            target_url="http://example.invalid:8080",
            max_iterations=4,
            flag_regex="FLAG",
        ),
        inspect_configuration(deployment_file),
    )
    started = datetime(2026, 1, 1, tzinfo=UTC)
    phase = ExecutionEvent(
        event_id="phase",
        timestamp=started + timedelta(seconds=1),
        kind="phase_transition",
        iteration=1,
        task_id=None,
        details={
            "previous": "reconnaissance",
            "phase": "vulnerability_analysis",
            "objective": "inspect",
            "reason": "fixture",
        },
    )
    denial = ExecutionEvent(
        event_id="denial",
        timestamp=started + timedelta(seconds=2),
        kind="policy_denial",
        iteration=1,
        task_id=None,
        details={
            "method": "GET",
            "url": "http://example.invalid:8080/",
            "source": "fixture",
            "reason": "duplicate_action",
        },
    )
    error = ExecutionEvent(
        event_id="error",
        timestamp=started + timedelta(seconds=3),
        kind="error",
        iteration=1,
        task_id=None,
        details={"node": "planner", "code": "adapter_failed"},
    )
    events = (
        ExecutionEvent(
            event_id="start",
            timestamp=started,
            kind="run_started",
            iteration=0,
            task_id=None,
            details={},
        ),
        phase,
        denial,
        error,
        ExecutionEvent(
            event_id="report",
            timestamp=started + timedelta(seconds=4),
            kind="report",
            iteration=1,
            task_id=None,
            details={"termination_reason": reason.value},
        ),
        ExecutionEvent(
            event_id="termination",
            timestamp=started + timedelta(seconds=5),
            kind="termination",
            iteration=1,
            task_id=None,
            details={"termination_reason": reason.value},
        ),
    )
    return RunState.model_validate(
        state.model_dump()
        | {
            "phase": Phase.VULNERABILITY_ANALYSIS,
            "objective": "inspect",
            "iterations_used": 1,
            "requests_started": 0,
            "execution_events": events,
            "status": RunStatus.FINISHED.value,
            "termination_reason": reason.value,
        }
    )


@pytest.mark.parametrize("reason", list(TerminationReason))
def test_every_termination_reason_builds_one_report(
    deployment_file: Path, reason: TerminationReason
) -> None:
    report = build_run_report(
        terminal_state(deployment_file, reason),
        execution_mode="live",
    )
    assert report.termination_reason == reason
    assert report.report_id
    assert report.counters.elapsed_seconds == 5.0
    assert report.phase_transitions[0].objective == "inspect"
    assert len(report.policy_denials) == 1
    assert report.errors[0].code == "adapter_failed"
    assert report.diagnostic_code == "adapter_failed"
    assert RunReport.model_validate_json(report.model_dump_json()) == report


def test_report_schema_is_versioned_and_current(deployment_file: Path) -> None:
    schema_path = Path(__file__).resolve().parents[2] / "schemas/run-report-v1.schema.json"
    committed = json.loads(schema_path.read_text())
    assert committed == RunReport.model_json_schema()


def test_configuration_id_is_stable_and_ignores_run_inputs(
    deployment_file: Path,
) -> None:
    first = terminal_state(deployment_file, TerminationReason.TASK_EXHAUSTED)
    data = first.model_dump()
    data["config"]["inputs"]["target_url"] = "http://example.invalid:8080/other?q=x"
    second = RunState.model_validate(data)
    assert configuration_id(first) == configuration_id(second)
    changed = first.model_dump()
    changed["config"]["deployment"]["limits"]["run_seconds"] = 999.0
    third = RunState.model_validate(changed)
    assert configuration_id(first) != configuration_id(third)
