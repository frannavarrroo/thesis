"""Passive component triage using the pinned catalogue and retained evidence."""

import hashlib

from ctf_harness.config import InspectionResult
from ctf_harness.contracts.enums import FindingStatus, VulnerabilityClass
from ctf_harness.contracts.evidence import EvidenceReference
from ctf_harness.contracts.findings import Finding, FindingStatusChange
from ctf_harness.contracts.run import RunState
from ctf_harness.ports import EvidenceStore


def assess_component(
    state: RunState,
    inspection: InspectionResult,
    store: EvidenceStore,
    *,
    finding_id: str,
    component_id: str,
    observed_version: str,
    reference: EvidenceReference,
) -> Finding | None:
    """Return a suspected finding for an exact catalogue version and identity line."""
    if inspection.files != state.config.file_identities:
        return None
    entry = inspection.lookup_component(component_id)
    if entry is None or entry.lab_id != state.config.lab_id:
        return None
    lab = next((lab for lab in inspection.labs if lab.lab_id == entry.lab_id), None)
    if (
        lab is None
        or lab.revision != state.config.lab_revision
        or lab.target_origin != state.config.target_origin
        or not any(
            p.procedure_id == entry.validation_procedure_id for p in lab.validation_procedures
        )
        or observed_version != entry.affected_versions
    ):
        return None

    metadata = next(
        (item for item in state.evidence_index if item.evidence_id == reference.evidence_id), None
    )
    if metadata is None or metadata.kind not in {"response_body", "dom_text"}:
        return None
    if metadata.kind == "response_body" and (
        metadata.media_type.partition(";")[0].strip().lower()
        not in state.config.deployment.capture.textual_media_types
    ):
        return None

    start, end = reference.start, reference.end
    if start is None or end is None or start >= end:
        return None
    try:
        content = store.read(EvidenceReference(evidence_id=reference.evidence_id))
        if len(content) != metadata.stored_bytes or (
            hashlib.sha256(content).hexdigest() != metadata.content_hash
        ):
            return None
        encoding = metadata.encoding or "utf-8"
        text = content.decode(encoding, errors="strict")
        identity = f"{entry.name}/{observed_version}"
        if any(char in identity for char in "\r\n"):
            return None
        if reference.offset_unit == "byte":
            start, end = len(content[:start].decode(encoding)), len(content[:end].decode(encoding))
            if reference.end is None or reference.end > len(content):
                return None
        if (
            end > len(text)
            or text[start:end] != identity
            or (start != 0 and text[start - 1] != "\n")
            or (end != len(text) and not text.startswith(("\n", "\r\n"), end))
            or (end == len(text) and metadata.truncated)
        ):
            return None
    except (OSError, ValueError, LookupError):
        return None

    return Finding(
        finding_id=finding_id,
        vulnerability_class=VulnerabilityClass.COMPONENT,
        affected_endpoint=state.config.target_origin,
        affected_parameter=None,
        component_id=entry.component_id,
        observed_version=observed_version,
        advisory_reference=entry.advisory_reference,
        status=FindingStatus.SUSPECTED,
        evidence=(reference,),
        validation_procedure_id=entry.validation_procedure_id,
        status_changes=(
            FindingStatusChange(
                status=FindingStatus.SUSPECTED,
                iteration=state.iterations_used,
                evidence=(reference,),
                reason="Captured component identity and affected version",
            ),
        ),
        creation_iteration=state.iterations_used,
    )
