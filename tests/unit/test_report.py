"""RP-01 deterministic terminal report contract."""

import asyncio
import hashlib
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from ctf_harness.cli import main
from ctf_harness.config import inspect_configuration
from ctf_harness.contracts.enums import (
    Phase,
    RunStatus,
    TaskStatus,
    TerminationReason,
    Worker,
)
from ctf_harness.contracts.evidence import EvidenceMetadata, ExecutionEvent
from ctf_harness.contracts.report import ReportArtifacts, RunReport
from ctf_harness.contracts.run import RunInputs, RunState, initial_state
from ctf_harness.contracts.tasks import TaskProposal, TaskRecord
from ctf_harness.graph import GraphRunExecutor
from ctf_harness.ports import EvidenceWrite, ModelResponse
from ctf_harness.report_writer import (
    LocalRunReportWriter,
    ReportPersistenceError,
    render_markdown,
)
from ctf_harness.reporting import build_run_report, configuration_id
from ctf_harness.testing.capture import InMemoryEvidenceStore
from ctf_harness.testing.scripted_model import ScriptedModel
from ctf_harness.testing.scripted_tool import ScriptedTool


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
    assert report.versions.model_id is None
    assert report.versions.worker_model_id == "gpt-4o"
    assert report.conclusion.flag_found is False
    assert report.conclusion.confirmed_finding_ids == ()
    assert report.conclusion.inconclusive
    assert RunReport.model_validate_json(report.model_dump_json()) == report


def test_report_schema_is_versioned_and_current(deployment_file: Path) -> None:
    schema_path = Path(__file__).resolve().parents[2] / "schemas/run-report-v2.schema.json"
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


def artifact_state(
    deployment_file: Path,
) -> tuple[RunState, InMemoryEvidenceStore]:
    state = terminal_state(deployment_file, TerminationReason.TASK_EXHAUSTED)
    content = b"fixture evidence"
    digest = hashlib.sha256(content).hexdigest()
    metadata = EvidenceMetadata(
        evidence_id="evidence-1",
        captured_at=datetime(2026, 1, 1, tzinfo=UTC),
        task_id="task-1",
        invocation_id="tool-1",
        content_hash=digest,
        artifact_location=f"sha256:{digest}",
        kind="response_body",
        media_type="text/plain",
        encoding="utf-8",
        stored_bytes=len(content),
        truncated=False,
    )
    task = TaskRecord(
        task_id="task-1",
        creation_iteration=1,
        phase=Phase.RECONNAISSANCE,
        objective="artifact fixture",
        proposal=TaskProposal(
            worker=Worker.HTTP,
            vulnerability_class="reconnaissance",
            template_id="fixture-read",
            template_revision="1",
            inputs={},
            evidence_dependencies=(),
        ),
        context_fingerprint="1" * 64,
        action_fingerprint="2" * 64,
        action_identity_fingerprint="3" * 64,
        context_version=1,
        status=TaskStatus.INTERRUPTED,
        interruption_reason="task_exhausted",
    )
    tool_event = ExecutionEvent(
        event_id="tool-start",
        timestamp=datetime(2026, 1, 1, 0, 0, 1, tzinfo=UTC),
        kind="invocation_start",
        iteration=1,
        task_id="task-1",
        details={"invocation_id": "tool-1", "node": "tool"},
    )
    state = RunState.model_validate(
        state.model_dump()
        | {
            "context_version": 1,
            "context_fingerprint": "1" * 64,
            "tasks": (task,),
            "evidence_index": (metadata,),
            "execution_events": (*state.execution_events, tool_event),
        }
    )
    store = InMemoryEvidenceStore()
    store.append(EvidenceWrite(metadata=metadata, content=content))
    return state, store


def test_local_report_writer_persists_resolving_artifacts(
    deployment_file: Path,
) -> None:
    state, store = artifact_state(deployment_file)
    report = build_run_report(state, execution_mode="live")
    artifacts = LocalRunReportWriter(store).write(state, report)
    root = deployment_file.parent.parent / "artifacts"
    json_path = root / artifacts.json_file.relative_path
    markdown_path = root / artifacts.markdown_file.relative_path
    evidence_path = root / artifacts.evidence[0].relative_path
    assert json.loads(json_path.read_text()) == report.model_dump(mode="json")
    markdown = markdown_path.read_text()
    assert markdown == render_markdown(report)
    assert "absence of a finding is not proof of security" in markdown
    assert evidence_path.read_bytes() == b"fixture evidence"
    assert evidence_path.name == state.evidence_index[0].content_hash
    assert artifacts.json_file.sha256 == hashlib.sha256(json_path.read_bytes()).hexdigest()
    assert artifacts.markdown_file.sha256 == hashlib.sha256(markdown_path.read_bytes()).hexdigest()
    assert artifacts.evidence[0].sha256 == state.evidence_index[0].content_hash
    for directory in (
        root,
        root / "runs",
        root / artifacts.directory,
        evidence_path.parent,
    ):
        assert directory.stat().st_mode & 0o777 == 0o700
    assert json_path.stat().st_mode & 0o777 == 0o600
    assert markdown_path.stat().st_mode & 0o777 == 0o600


def test_local_report_writer_reuses_identical_evidence_and_rejects_conflicts(
    deployment_file: Path,
) -> None:
    state, store = artifact_state(deployment_file)
    report = build_run_report(state, execution_mode="live")
    writer = LocalRunReportWriter(store)
    root = deployment_file.parent.parent / "artifacts"
    relative = Path("runs") / hashlib.sha256(state.run_id.encode()).hexdigest()
    evidence_path = root / relative / "evidence" / state.evidence_index[0].content_hash
    evidence_path.parent.mkdir(parents=True)
    evidence_path.write_bytes(b"different")
    with pytest.raises(ReportPersistenceError, match="evidence_artifact_conflict"):
        writer.write(state, report)


def test_local_report_writer_deduplicates_identical_evidence_content(
    deployment_file: Path,
) -> None:
    state, store = artifact_state(deployment_file)
    duplicate = state.evidence_index[0].model_copy(update={"evidence_id": "evidence-2"})
    store.append(
        EvidenceWrite(
            metadata=duplicate,
            content=b"fixture evidence",
        )
    )
    state = RunState.model_validate(
        state.model_dump() | {"evidence_index": (*state.evidence_index, duplicate)}
    )
    report = build_run_report(state, execution_mode="live")
    artifacts = LocalRunReportWriter(store).write(state, report)
    assert len(artifacts.evidence) == 1
    assert artifacts.evidence[0].sha256 == state.evidence_index[0].content_hash


class FailingWriter:
    def write(self, state: RunState, report: RunReport) -> ReportArtifacts:
        raise ReportPersistenceError("PRIVATE")


def test_report_persistence_failure_is_not_success(
    deployment_file: Path,
) -> None:
    state = initial_state(
        "run-failure",
        RunInputs(
            target_url="http://example.invalid:8080",
            max_iterations=2,
            flag_regex="FLAG",
        ),
        inspect_configuration(deployment_file),
    )
    executor = GraphRunExecutor(
        planner=ScriptedModel(
            [
                ModelResponse(
                    content=(
                        '{"kind":"task_exhausted","reasoning":"Report fixture complete.",'
                        '"reason":"done"}'
                    ),
                    model_id="stub",
                    usage={},
                )
            ]
        ),
        http_worker=ScriptedModel([]),
        browser_worker=ScriptedModel([]),
        tool=ScriptedTool([]),
        report_writer=FailingWriter(),
    )
    outcome = asyncio.run(executor.execute(state))
    assert outcome.report_persistence_failed
    assert outcome.report_artifacts is None
    assert outcome.termination_reason == TerminationReason.TASK_EXHAUSTED
    assert outcome.diagnostic_code == "report_persistence_failed"
    assert "PRIVATE" not in outcome.model_dump_json()


def test_cli_report_persistence_failure_is_non_success(
    deployment_file: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("CTF_HARNESS_CONFIG", str(deployment_file))
    executor = GraphRunExecutor(
        planner=ScriptedModel(
            [
                ModelResponse(
                    content=(
                        '{"kind":"task_exhausted","reasoning":"Report fixture complete.",'
                        '"reason":"done"}'
                    ),
                    model_id="stub",
                    usage={},
                )
            ]
        ),
        http_worker=ScriptedModel([]),
        browser_worker=ScriptedModel([]),
        tool=ScriptedTool([]),
        report_writer=FailingWriter(),
    )
    assert (
        main(
            [
                "run",
                "--target-url",
                "http://example.invalid:8080",
                "--max-iterations",
                "2",
                "--flag-regex",
                "FLAG",
            ],
            executor=executor,
        )
        == 1
    )
    captured = capsys.readouterr()
    assert "report_persistence_failed" in captured.err
    assert "PRIVATE" not in captured.err


def test_live_graph_auto_writes_report_artifacts(
    deployment_file: Path,
) -> None:
    state = initial_state(
        "run-auto-write",
        RunInputs(
            target_url="http://example.invalid:8080",
            max_iterations=2,
            flag_regex="FLAG",
        ),
        inspect_configuration(deployment_file),
    )
    executor = GraphRunExecutor(
        planner=ScriptedModel(
            [
                ModelResponse(
                    content=(
                        '{"kind":"task_exhausted","reasoning":"Report fixture complete.",'
                        '"reason":"done"}'
                    ),
                    model_id="stub",
                    usage={},
                )
            ]
        ),
        http_worker=ScriptedModel([]),
        browser_worker=ScriptedModel([]),
        tool=ScriptedTool([]),
        evidence_store=InMemoryEvidenceStore(),
        execution_mode="live",
    )
    outcome = asyncio.run(executor.execute(state))
    assert not outcome.report_persistence_failed
    assert outcome.report_artifacts is not None
    root = deployment_file.parent.parent / "artifacts"
    assert (root / outcome.report_artifacts.json_file.relative_path).is_file()
    assert (root / outcome.report_artifacts.markdown_file.relative_path).is_file()
