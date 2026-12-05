import hashlib
import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from ctf_harness.config import (
    Limits,
    ModelConfiguration,
    configuration_path,
    inspect_configuration,
)


def test_inspection_hashes_exact_inputs_without_creating_outputs(deployment_file: Path) -> None:
    inspection = inspect_configuration(deployment_file)
    assert not inspection.live_execution_available
    assert len(inspection.files) == 3
    for identity in inspection.files:
        assert identity.sha256 == hashlib.sha256(Path(identity.path).read_bytes()).hexdigest()
    assert inspection.labs[0].action_templates == ()
    assert not inspection.labs[0].ssrf.available
    assert any("NOT verified" in notice for notice in inspection.notices)
    assert any("unconfigured" in notice for notice in inspection.notices)
    assert not (deployment_file.parent.parent / "artifacts").exists()


def test_paths_are_relative_to_deployment_not_cwd(
    deployment_file: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    assert inspect_configuration(deployment_file).labs[0].lab_id == "synthetic-example"


def test_environment_path_override(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("CTF_HARNESS_CONFIG", raising=False)
    assert configuration_path() == Path("config/deployment.toml")
    monkeypatch.setenv("CTF_HARNESS_CONFIG", "/tmp/custom.toml")
    assert configuration_path() == Path("/tmp/custom.toml")


@pytest.mark.parametrize("field", list(Limits.model_fields))
@pytest.mark.parametrize("invalid", [0, -1, float("inf"), float("nan"), True, "unbounded"])
def test_invalid_limits(deployment_file: Path, field: str, invalid: object) -> None:
    limits = inspect_configuration(deployment_file).configuration.limits.model_dump()
    limits[field] = invalid
    with pytest.raises(ValidationError):
        Limits.model_validate(limits)


@pytest.mark.parametrize("field", list(Limits.model_fields))
def test_missing_limits(deployment_file: Path, field: str) -> None:
    limits = inspect_configuration(deployment_file).configuration.limits.model_dump()
    del limits[field]
    with pytest.raises(ValidationError):
        Limits.model_validate(limits)


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ('schema_version = "2"', 'schema_version = "2"\nunknown = true'),
        ("../manifests/labs/example.json", "../manifests/labs/missing.json"),
        (
            'lab_manifests = ["../manifests/labs/example.json"]',
            'lab_manifests = ["../manifests/labs/example.json", "../manifests/labs/copy.json"]',
        ),
    ],
)
def test_invalid_deployment_references(deployment_file: Path, old: str, new: str) -> None:
    manifest = deployment_file.parent.parent / "manifests/labs/example.json"
    manifest.with_name("copy.json").write_bytes(manifest.read_bytes())
    deployment_file.write_text(deployment_file.read_text().replace(old, new))
    with pytest.raises((ValueError, OSError)):
        inspect_configuration(deployment_file)


def test_component_validation_reference_must_resolve(deployment_file: Path) -> None:
    path = deployment_file.parent.parent / "catalogues/components.example.json"
    data = json.loads(path.read_text())
    data["entries"] = [
        {
            "component_id": "test",
            "name": "test",
            "affected_versions": "1",
            "advisory_reference": "local-test",
            "lab_id": "synthetic-example",
            "validation_procedure_id": "missing",
        }
    ]
    path.write_text(json.dumps(data))
    with pytest.raises(ValueError, match="unresolved validation"):
        inspect_configuration(deployment_file)


def test_prompt_budget_configuration_is_pinned(deployment_file: Path) -> None:
    configuration = inspect_configuration(deployment_file).configuration
    assert configuration.schema_version == "2"
    assert configuration.versions.prompt_revision == "live-v5"
    assert configuration.model.tokenizer == "utf8-byte-ceiling-v1"
    assert configuration.model.truncation_algorithm == "drop-oldest-items-v1"
    assert configuration.model.structured_output == "function_calling"


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("tokenizer", "provider-tokenizer-alias"),
        ("truncation_algorithm", "semantic-compression"),
    ],
)
def test_invalid_prompt_budget_configuration(deployment_file: Path, field: str, value: str) -> None:
    model = inspect_configuration(deployment_file).configuration.model.model_dump()
    model[field] = value
    with pytest.raises(ValidationError):
        ModelConfiguration.model_validate(model)
    del model[field]
    with pytest.raises(ValidationError):
        ModelConfiguration.model_validate(model)


@pytest.mark.parametrize("value", ["json_schema", "json_object", "prompt_only"])
def test_structured_output_requires_function_calling(deployment_file: Path, value: str) -> None:
    model = inspect_configuration(deployment_file).configuration.model.model_dump()
    model["structured_output"] = value
    with pytest.raises(ValidationError):
        ModelConfiguration.model_validate(model)
