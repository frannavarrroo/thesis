"""Read-only checks for retained evidence and fixture observables."""

from hashlib import sha256

from ctf_harness.config import InspectionResult
from ctf_harness.contracts.evidence import EvidenceMetadata, EvidenceReference
from ctf_harness.contracts.findings import Observation
from ctf_harness.contracts.run import RunState
from ctf_harness.contracts.tasks import TaskRecord, WorkerResult
from ctf_harness.ports import EvidenceStore


def _retained(store: EvidenceStore, metadata: EvidenceMetadata) -> bytes:
    try:
        content = store.read(EvidenceReference(evidence_id=metadata.evidence_id))
    except (LookupError, OSError, ValueError):
        raise ValueError("retained evidence unavailable") from None
    if (
        len(content) != metadata.stored_bytes
        or sha256(content).hexdigest() != metadata.content_hash
    ):
        raise ValueError("retained evidence integrity failure")
    return content


def _text(content: bytes, metadata: EvidenceMetadata) -> str:
    try:
        return content.decode(metadata.encoding or "utf-8", errors="strict")
    except (LookupError, UnicodeError):
        raise ValueError("retained evidence cannot be decoded") from None


def observations_for(
    state: RunState, task: TaskRecord, result: WorkerResult, store: EvidenceStore | None
) -> tuple[Observation, ...]:
    if not result.observation_spans:
        return ()
    if store is None or task.tool_result is None:
        raise ValueError("observation requires retained tool evidence")
    evidence = {item.evidence_id: item for item in state.evidence_index}
    observations: list[Observation] = []
    for reference in result.observation_spans:
        if reference.start is not None and reference.start == reference.end:
            # Models commonly use 0,0 to mean "no observation". Treat it as empty rather
            # than turning the whole interpretation into invalid output.
            continue
        metadata = evidence.get(reference.evidence_id)
        if (
            metadata is None
            or metadata.task_id != task.task_id
            or metadata.invocation_id != task.tool_result.invocation_id
            or reference.evidence_id not in task.tool_result.evidence_ids
            or metadata.kind not in {"response_body", "dom_text"}
        ):
            raise ValueError("unrelated observation evidence")
        content = _retained(store, metadata)
        start, end = reference.start, reference.end
        sequence = _text(content, metadata) if reference.offset_unit == "character" else content
        if start is None or end is None or not 0 <= start < end <= len(sequence):
            raise ValueError("invalid observation span")
        excerpt = sequence[start:end]
        if isinstance(excerpt, bytes):
            # Validate both boundaries in the original encoding.
            _text(content[:start], metadata)
            _text(content[:end], metadata)
            excerpt = _text(excerpt, metadata)
        observations.append(
            Observation(
                observation_id=f"observation-{state.iterations_used}-{len(observations) + 1}",
                statement=excerpt,
                evidence=(reference,),
                creation_iteration=state.iterations_used,
            )
        )
    return tuple(observations)


def matches_registered_observable(
    state: RunState,
    inspection: InspectionResult,
    store: EvidenceStore,
    *,
    procedure_id: str,
    observable_id: str,
    evidence_id: str,
) -> bool:
    """Compare a complete capture with a registered exact textual expectation."""
    if inspection.files != state.config.file_identities:
        return False
    lab = next(
        (
            item
            for item in inspection.labs
            if (item.lab_id, item.revision, item.target_origin)
            == (state.config.lab_id, state.config.lab_revision, state.config.target_origin)
        ),
        None,
    )
    if lab is None:
        return False
    procedure = next(
        (item for item in lab.validation_procedures if item.procedure_id == procedure_id), None
    )
    observable = next(
        (item for item in lab.observables if item.observable_id == observable_id), None
    )
    if procedure is None or observable is None or observable_id not in procedure.observable_ids:
        return False
    metadata = next(
        (item for item in state.evidence_index if item.evidence_id == evidence_id), None
    )
    if metadata is None or metadata.truncated or metadata.kind != observable.evidence_kind:
        return False
    task = next((item for item in state.tasks if item.task_id == metadata.task_id), None)
    if (
        task is None
        or task.proposal.template_id not in procedure.action_template_ids
        or task.tool_result is None
        or metadata.invocation_id != task.tool_result.invocation_id
        or evidence_id not in task.tool_result.evidence_ids
        or metadata.kind not in {"response_body", "dom_text"}
        or not isinstance(observable.expected, str)
    ):
        return False
    try:
        return _text(_retained(store, metadata), metadata) == observable.expected
    except ValueError:
        return False
