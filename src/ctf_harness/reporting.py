"""Pure RP-01 report construction from committed terminal state."""

import hashlib
from collections import Counter as CounterMap

from ctf_harness.contracts.enums import FindingStatus
from ctf_harness.contracts.report import (
    CaptureCoverage,
    FlagEvidence,
    PhaseTransition,
    ReportConclusion,
    ReportCounters,
    ReportError,
    ReportVersions,
    RunReport,
)
from ctf_harness.contracts.run import RunState
from ctf_harness.fingerprints import canonical_bytes
from ctf_harness.runtime_versions import installed_runtime_versions


def configuration_id(state: RunState) -> str:
    payload = state.config.model_dump(mode="json", exclude={"inputs"})
    model = payload["deployment"]["model"]
    model.pop("credential_reference", None)
    return hashlib.sha256(canonical_bytes(payload)).hexdigest()


def build_run_report(state: RunState, *, execution_mode: str) -> RunReport:
    """Build exactly one report; callers invoke this only in the report phase."""
    if state.termination_reason is None:
        raise ValueError("terminal report requires a termination reason")
    started = next(
        (event for event in state.execution_events if event.kind == "run_started"),
        None,
    )
    completed = next(
        (event for event in reversed(state.execution_events) if event.kind == "termination"),
        None,
    )
    if started is None or completed is None:
        raise ValueError("terminal events are incomplete")
    errors = tuple(
        ReportError(
            node=str(event.details["node"]),
            iteration=event.iteration,
            task_id=event.task_id,
            code=str(event.details["code"]),
        )
        for event in state.execution_events
        if event.kind == "error"
    )
    phases = tuple(
        PhaseTransition(
            iteration=event.iteration,
            previous=event.details["previous"],
            phase=event.details["phase"],
            objective=str(event.details["objective"]),
            reason=str(event.details["reason"]),
        )
        for event in state.execution_events
        if event.kind == "phase_transition"
    )
    evidence_by_kind = CounterMap(item.kind for item in state.evidence_index)
    capture = CaptureCoverage(
        textual_media_types=state.config.deployment.capture.textual_media_types,
        decoding=state.config.deployment.capture.decoding,
        truncation=state.config.deployment.capture.truncation,
        stored_response_bytes=state.config.deployment.limits.stored_response_bytes,
        evidence_count=len(state.evidence_index),
        evidence_by_kind=dict(sorted(evidence_by_kind.items())),
        truncated_evidence_ids=tuple(
            item.evidence_id for item in state.evidence_index if item.truncated
        ),
        matching_incomplete=any(
            event.kind == "matching_incomplete" for event in state.execution_events
        ),
    )
    flag = None
    if state.flag_matches:
        match = state.flag_matches[0]
        metadata = next(
            (item for item in state.evidence_index if item.evidence_id == match.evidence_id),
            None,
        )
        if metadata is None:
            raise ValueError("flag evidence does not resolve")
        flag = FlagEvidence(match=match, evidence=metadata)
    confirmed_finding_ids = tuple(
        finding.finding_id
        for finding in state.findings
        if finding.status == FindingStatus.CONFIRMED
    )
    deployment = state.config.deployment
    payload: dict[str, object] = {
        "generated_at": completed.timestamp.isoformat(),
        "run_id": state.run_id,
        "configuration_id": configuration_id(state),
        "lab_id": state.config.lab_id,
        "lab_revision": state.config.lab_revision,
        "target_origin": state.config.target_origin,
        "inputs": state.config.inputs.model_dump(mode="json"),
        "execution_mode": execution_mode,
        "versions": ReportVersions(
            runtime=state.runtime_versions or installed_runtime_versions(),
            deployment=deployment.versions,
            provider=deployment.model.provider,
            model_id=deployment.model.model_id,
            worker_model_id=deployment.model.effective_worker_model_id,
            mutable_alias=deployment.model.mutable_alias,
            tokenizer=deployment.model.tokenizer,
            prompt_truncation=deployment.model.truncation_algorithm,
            regex=state.regex_metadata,
        ).model_dump(mode="json"),
        "file_identities": [item.model_dump(mode="json") for item in state.config.file_identities],
        "limits": deployment.limits.model_dump(mode="json"),
        "capture": capture.model_dump(mode="json"),
        "started_at": started.timestamp.isoformat(),
        "completed_at": completed.timestamp.isoformat(),
        "counters": ReportCounters(
            iterations_used=state.iterations_used,
            requests_started=state.requests_started,
            elapsed_seconds=(completed.timestamp - started.timestamp).total_seconds(),
        ).model_dump(mode="json"),
        "termination_reason": state.termination_reason.value,
        "conclusion": ReportConclusion(
            flag_found=flag is not None,
            confirmed_finding_ids=confirmed_finding_ids,
            inconclusive=flag is None and not confirmed_finding_ids,
        ).model_dump(mode="json"),
        "diagnostic_code": errors[-1].code if errors else None,
        "flag": flag.model_dump(mode="json") if flag is not None else None,
        "tasks": [item.model_dump(mode="json") for item in state.tasks],
        "observations": [item.model_dump(mode="json") for item in state.observations],
        "hypotheses": [item.model_dump(mode="json") for item in state.hypotheses],
        "findings": [item.model_dump(mode="json") for item in state.findings],
        "evidence_index": [item.model_dump(mode="json") for item in state.evidence_index],
        "model_usage": [item.model_dump(mode="json") for item in state.model_usage],
        "phase_transitions": [item.model_dump(mode="json") for item in phases],
        "policy_denials": [
            event.model_dump(mode="json")
            for event in state.execution_events
            if event.kind == "policy_denial"
        ],
        "errors": [item.model_dump(mode="json") for item in errors],
    }
    payload["report_id"] = hashlib.sha256(canonical_bytes(payload)).hexdigest()
    return RunReport.model_validate(payload)
