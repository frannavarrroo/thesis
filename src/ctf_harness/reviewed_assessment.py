"""Deterministic reviewed-observable confirmation for vulnerability findings."""

from ctf_harness.contracts.enums import FindingStatus, VulnerabilityClass
from ctf_harness.contracts.evidence import EvidenceReference
from ctf_harness.contracts.findings import Finding, FindingStatusChange
from ctf_harness.contracts.run import RunState
from ctf_harness.contracts.tasks import TaskRecord


def reviewed_findings_for(state: RunState, task: TaskRecord) -> tuple[Finding, ...]:
    vulnerability_class = task.proposal.vulnerability_class
    if vulnerability_class not in {VulnerabilityClass.SQLI, VulnerabilityClass.SSRF}:
        return ()
    expected = {
        observable.observable_id: observable.expected
        for observable in state.config.observables
        if isinstance(observable.expected, str)
    }
    evidence = {item.evidence_id: item for item in state.evidence_index}
    findings: list[Finding] = []
    for match in state.flag_matches:
        metadata = evidence.get(match.evidence_id)
        if metadata is None or metadata.task_id != task.task_id or metadata.kind != "response_body":
            continue
        procedure = next(
            (
                item
                for item in state.config.validation_procedures
                if task.proposal.template_id in item.action_template_ids
                and any(expected.get(key) == match.text for key in item.observable_ids)
            ),
            None,
        )
        if procedure is None:
            continue
        reference = EvidenceReference(
            evidence_id=match.evidence_id,
            start=match.start,
            end=match.end,
        )
        findings.append(
            Finding(
                finding_id=f"finding-{vulnerability_class.value}-{task.task_id}",
                vulnerability_class=vulnerability_class,
                affected_endpoint=state.config.target_origin,
                affected_parameter=(
                    sorted(task.proposal.inputs)[0] if task.proposal.inputs else None
                ),
                component_id=None,
                status=FindingStatus.CONFIRMED,
                evidence=(reference,),
                validation_procedure_id=procedure.procedure_id,
                status_changes=(
                    FindingStatusChange(
                        status=FindingStatus.CONFIRMED,
                        iteration=state.iterations_used,
                        evidence=(reference,),
                        reason=procedure.confirmation_rule,
                    ),
                ),
                creation_iteration=state.iterations_used,
            )
        )
        break
    return tuple(findings)
