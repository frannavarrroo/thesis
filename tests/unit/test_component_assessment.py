from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path

import pytest

from ctf_harness.component_assessment import assess_component
from ctf_harness.config import inspect_configuration
from ctf_harness.contracts.evidence import EvidenceMetadata, EvidenceReference
from ctf_harness.contracts.labs import ComponentCatalogue, ComponentEntry, ValidationProcedure
from ctf_harness.contracts.run import RunInputs, initial_state
from ctf_harness.ports import EvidenceWrite
from ctf_harness.testing.capture import InMemoryEvidenceStore


@pytest.mark.parametrize(
    "case",
    ["banner", "misleading", "irrelevant", "missing", "cross_lab", "procedure", "corrupt"],
)
def test_assess_component(deployment_file: Path, case: str) -> None:
    original = inspect_configuration(deployment_file)
    lab = original.labs[0]
    procedure = ValidationProcedure(
        procedure_id="review",
        revision="1",
        preconditions=(),
        action_template_ids=("fixture",),
        observable_ids=("fixture_observable",),
        confirmation_rule="separate review",
        refutation_rule="separate review",
        inconclusive_rule="insufficient evidence",
    )
    entry = ComponentEntry(
        component_id="fixture",
        name="Sample",
        affected_versions="1.2",
        advisory_reference="fixture-advisory",
        lab_id="other" if case == "cross_lab" else lab.lab_id,
        validation_procedure_id="missing" if case == "procedure" else procedure.procedure_id,
    )
    inspection = original.model_copy(
        update={
            "catalogue": ComponentCatalogue(catalogue_id="test", revision="1", entries=(entry,)),
            "labs": (lab.model_copy(update={"validation_procedures": (procedure,)}),),
        }
    )
    inputs = RunInputs(target_url=lab.target_origin, max_iterations=4, flag_regex="FLAG")
    state = initial_state("test", inputs, inspection)
    content = {
        "misleading": b"Sample/1.20",
        "irrelevant": b"Different/1.2",
    }.get(case, b"Sample/1.2")
    metadata = EvidenceMetadata(
        evidence_id="body",
        captured_at=datetime.now(UTC),
        task_id="task-1",
        invocation_id="invocation-3",
        content_hash=sha256(content).hexdigest(),
        artifact_location="memory",
        kind="response_body",
        media_type="text/plain",
        encoding="utf-8",
        stored_bytes=len(content),
        truncated=False,
    )
    state = state.model_copy(update={"evidence_index": (metadata,)})
    store = InMemoryEvidenceStore()
    if case != "missing":
        store.append(
            EvidenceWrite(
                metadata=metadata,
                content=b"Altered/99" if case == "corrupt" else content,
            )
        )
    reference = EvidenceReference(evidence_id="body", start=0, end=10, offset_unit="byte")
    finding = assess_component(
        state,
        inspection,
        store,
        finding_id="finding-1",
        component_id="fixture",
        observed_version="1.2",
        reference=reference,
    )
    if case != "banner":
        assert finding is None
    else:
        assert finding is not None
        assert finding.status.value == "suspected"
        assert finding.observed_version == "1.2"
        assert finding.advisory_reference == "fixture-advisory"
        assert finding.evidence == (reference,)
