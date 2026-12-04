"""RP-02 local JSON, Markdown, and content-addressed evidence persistence."""

import hashlib
import os
from pathlib import Path
from typing import Protocol

from ctf_harness.contracts.evidence import EvidenceReference
from ctf_harness.contracts.report import ArtifactFile, ReportArtifacts, RunReport
from ctf_harness.contracts.run import RunState
from ctf_harness.ports import EvidenceStore


class ReportPersistenceError(RuntimeError):
    """Sanitized local report/evidence persistence failure."""


class ReportWriter(Protocol):
    def write(self, state: RunState, report: RunReport) -> ReportArtifacts: ...


def ensure_private_directory(root: Path, relative: Path) -> Path:
    """Create and chmod every directory from root through relative to 0700."""
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    root.chmod(0o700)
    current = root
    for part in relative.parts:
        if part in {"", "."}:
            continue
        current = current / part
        current.mkdir(mode=0o700, exist_ok=True)
        current.chmod(0o700)
    return current


def write_private_text(path: Path, content: str) -> None:
    """Truncate or create a text file with owner-only permissions."""
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            stream.write(content)
    except OSError:
        path.unlink(missing_ok=True)
        raise


def _artifact_file(root: Path, relative: Path, content: bytes) -> ArtifactFile:
    destination = root / relative
    ensure_private_directory(root, relative.parent)
    try:
        descriptor = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        raise ReportPersistenceError("artifact_already_exists") from None
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(content)
    except OSError:
        destination.unlink(missing_ok=True)
        raise ReportPersistenceError("artifact_write_failed") from None
    return ArtifactFile(
        relative_path=relative.as_posix(),
        sha256=hashlib.sha256(content).hexdigest(),
        byte_count=len(content),
    )


def _reuse_or_write_evidence(root: Path, relative: Path, content: bytes) -> ArtifactFile:
    destination = root / relative
    digest = hashlib.sha256(content).hexdigest()
    if destination.exists():
        try:
            existing = destination.read_bytes()
        except OSError:
            raise ReportPersistenceError("evidence_read_failed") from None
        if hashlib.sha256(existing).hexdigest() != digest or existing != content:
            raise ReportPersistenceError("evidence_artifact_conflict")
        return ArtifactFile(
            relative_path=relative.as_posix(),
            sha256=digest,
            byte_count=len(content),
        )
    return _artifact_file(root, relative, content)


def _cell(value: object) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


def render_markdown(report: RunReport) -> str:
    lines = [
        "# CTF Harness Run Report",
        "",
        "## Run",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| Run ID | {_cell(report.run_id)} |",
        f"| Configuration ID | {_cell(report.configuration_id)} |",
        f"| Lab | {_cell(report.lab_id)} revision {_cell(report.lab_revision)} |",
        f"| Termination | {_cell(report.termination_reason.value)} |",
        f"| Iterations | {report.counters.iterations_used} |",
        f"| Requests | {report.counters.requests_started} |",
        f"| Elapsed seconds | {report.counters.elapsed_seconds} |",
        "",
        "## Conclusion",
        "",
    ]
    if report.conclusion.flag_found and report.flag is not None:
        lines.append(
            f"Flag found in `{_cell(report.flag.match.evidence_id)}` at characters "
            f"{report.flag.match.start}-{report.flag.match.end}."
        )
    if report.conclusion.confirmed_finding_ids:
        lines.append(
            "Confirmed findings: "
            + ", ".join(f"`{_cell(item)}`" for item in report.conclusion.confirmed_finding_ids)
            + "."
        )
    if report.conclusion.inconclusive:
        lines.append(
            "The run is incomplete or inconclusive. No confirmed vulnerability finding "
            "is claimed; absence of a finding is not proof of security."
        )
    lines.extend(
        [
            "",
            "## Tasks",
            "",
            "| Task | Status | Worker | Assessment |",
            "| --- | --- | --- | --- |",
        ]
    )
    for task in report.tasks:
        assessment = task.assessment.assessment.value if task.assessment else "none"
        lines.append(
            f"| {_cell(task.task_id)} | {_cell(task.status.value)} | "
            f"{_cell(task.proposal.worker.value)} | {_cell(assessment)} |"
        )
    lines.extend(
        [
            "",
            "## Findings",
            "",
            "| Finding | Class | Status | Evidence | Validation |",
            "| --- | --- | --- | --- | --- |",
        ]
    )
    for finding in report.findings:
        evidence = ", ".join(item.evidence_id for item in finding.evidence)
        lines.append(
            f"| {_cell(finding.finding_id)} | {_cell(finding.vulnerability_class.value)} | "
            f"{_cell(finding.status.value)} | {_cell(evidence)} | "
            f"{_cell(finding.validation_procedure_id)} |"
        )
    lines.extend(
        [
            "",
            "## Capture",
            "",
            f"- Evidence records: {report.capture.evidence_count}",
            f"- Truncated evidence: {', '.join(report.capture.truncated_evidence_ids) or 'none'}",
            f"- Matching incomplete: {str(report.capture.matching_incomplete).lower()}",
            f"- Stored response limit: {report.capture.stored_response_bytes} bytes",
            "",
            "## Policy Denials",
            "",
        ]
    )
    for denial in report.policy_denials:
        lines.append(
            f"- `{_cell(denial.details.get('reason', 'unknown'))}` "
            f"{_cell(denial.details.get('method', ''))} "
            f"{_cell(denial.details.get('url', ''))}"
        )
    if not report.policy_denials:
        lines.append("- None")
    lines.extend(["", "## Errors", ""])
    for error in report.errors:
        lines.append(f"- `{_cell(error.code)}` at {_cell(error.node)} iteration {error.iteration}")
    if not report.errors:
        lines.append("- None")
    return "\n".join(lines) + "\n"


class LocalRunReportWriter:
    def __init__(self, evidence_store: EvidenceStore) -> None:
        self.evidence_store = evidence_store

    def write(self, state: RunState, report: RunReport) -> ReportArtifacts:
        if not state.config.file_identities:
            raise ReportPersistenceError("artifact_root_unavailable")
        deployment = Path(state.config.file_identities[0].path).resolve()
        root = deployment.parent / state.config.deployment.artifact_directory
        run_key = hashlib.sha256(state.run_id.encode("utf-8")).hexdigest()
        relative_directory = Path("runs") / run_key
        ensure_private_directory(root, Path("."))

        evidence_files: dict[str, ArtifactFile] = {}
        for metadata in state.evidence_index:
            try:
                content = self.evidence_store.read(
                    EvidenceReference(evidence_id=metadata.evidence_id)
                )
            except Exception:
                raise ReportPersistenceError("evidence_read_failed") from None
            digest = hashlib.sha256(content).hexdigest()
            if len(content) != metadata.stored_bytes or digest != metadata.content_hash:
                raise ReportPersistenceError("evidence_integrity_failed")
            relative = relative_directory / "evidence" / digest
            evidence_files[digest] = _reuse_or_write_evidence(root, relative, content)

        markdown_content = render_markdown(report).encode("utf-8")
        markdown = _artifact_file(
            root,
            relative_directory / "report.md",
            markdown_content,
        )
        json_content = (report.model_dump_json(indent=2, exclude_none=False) + "\n").encode("utf-8")
        json_file = _artifact_file(
            root,
            relative_directory / "report.json",
            json_content,
        )
        return ReportArtifacts(
            directory=relative_directory.as_posix(),
            json_file=json_file,
            markdown_file=markdown,
            evidence=tuple(evidence_files[key] for key in sorted(evidence_files)),
        )
