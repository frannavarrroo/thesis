import hashlib
from pathlib import Path

from ctf_harness.config import inspect_configuration
from ctf_harness.contracts.labs import ComponentCatalogue, ComponentEntry


def test_component_lookup_uses_inspected_snapshot(deployment_file: Path) -> None:
    inspection = inspect_configuration(deployment_file)
    path = Path(inspection.files[-1].path)
    assert inspection.catalogue_sha256 == hashlib.sha256(path.read_bytes()).hexdigest()
    entry = ComponentEntry(
        component_id="sample",
        name="Sample",
        affected_versions="1",
        advisory_reference="local-reference",
        lab_id="synthetic",
        validation_procedure_id="offline",
    )
    snapshot = inspection.model_copy(
        update={
            "catalogue": ComponentCatalogue(catalogue_id="example", revision="2", entries=(entry,)),
        }
    )
    path.unlink()
    assert snapshot.lookup_component("sample") == entry
    assert snapshot.lookup_component("unknown") is None
