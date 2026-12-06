"""Compatibility wrapper for SQLi reviewed-observable confirmation."""

from ctf_harness.contracts.findings import Finding
from ctf_harness.contracts.run import RunState
from ctf_harness.contracts.tasks import TaskRecord
from ctf_harness.reviewed_assessment import reviewed_findings_for


def sqli_findings_for(state: RunState, task: TaskRecord) -> tuple[Finding, ...]:
    return reviewed_findings_for(state, task)
