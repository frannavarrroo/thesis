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
from ctf_harness.contracts.enums import VulnerabilityClass, Worker
from ctf_harness.contracts.labs import ActionTemplate
from ctf_harness.contracts.run import RunInputs, initial_state
from ctf_harness.contracts.tasks import HTTPRequest
from ctf_harness.scope import PolicyViolation
from ctf_harness.template_policy import authorize_action, template_supports_worker

ROOT = Path(__file__).resolve().parents[2]


def test_inspection_hashes_exact_inputs_without_creating_outputs(deployment_file: Path) -> None:
    inspection = inspect_configuration(deployment_file)
    assert not inspection.live_execution_available
    assert len(inspection.files) == 3
    for identity in inspection.files:
        assert identity.sha256 == hashlib.sha256(Path(identity.path).read_bytes()).hexdigest()
    assert [template.template_id for template in inspection.labs[0].action_templates] == [
        "synthetic"
    ]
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
    assert configuration.versions.prompt_revision == "live-v16"
    assert configuration.model.tokenizer == "utf8-byte-ceiling-v1"
    assert configuration.model.truncation_algorithm == "drop-oldest-items-v1"
    assert configuration.model.structured_output == "function_calling"
    assert configuration.model.reasoning_effort_placement == "top_level"
    assert configuration.model.planner_reasoning_effort == "medium"
    assert configuration.model.worker_reasoning_effort == "none"


def test_worker_model_id_falls_back_to_planner_model(deployment_file: Path) -> None:
    inspection = inspect_configuration(deployment_file.parent / "deployment.live.example.toml")
    configuration = inspection.configuration.model
    assert configuration.model_id == "gpt-5.4"
    assert configuration.worker_model_id == "gpt-5.4"
    assert configuration.effective_worker_model_id == "gpt-5.4"
    fallback = configuration.model_copy(
        update={"model_id": "planner-model", "worker_model_id": None}
    )
    assert fallback.effective_worker_model_id == "planner-model"


def test_ccad_profile_configures_qwen_with_environment_credentials() -> None:
    inspection = inspect_configuration(ROOT / "config/deployment.ccad.example.toml")
    model = inspection.configuration.model
    assert inspection.live_execution_available
    assert model.provider == "openai-compatible"
    assert model.model_id == "vllm/qwen4-35b"
    assert model.worker_model_id == "vllm/qwen4-35b"
    assert model.base_url == "https://chat.ccad.unc.edu.ar/api"
    assert model.credential_reference == "env:CCAD_API_KEY"
    assert model.mutable_alias
    assert model.reasoning_effort_placement == "qwen_chat_template"
    assert model.planner_reasoning_effort == "high"
    assert model.worker_reasoning_effort == "high"


@pytest.mark.parametrize("effort", ["none", "low", "medium", "high", "xhigh"])
def test_planner_reasoning_effort_accepts_supported_values(
    deployment_file: Path, effort: str
) -> None:
    model = inspect_configuration(deployment_file).configuration.model.model_dump()
    model["planner_reasoning_effort"] = effort
    assert ModelConfiguration.model_validate(model).planner_reasoning_effort == effort


def test_planner_reasoning_effort_defaults_to_medium(deployment_file: Path) -> None:
    model = inspect_configuration(deployment_file).configuration.model.model_dump()
    del model["planner_reasoning_effort"]
    assert ModelConfiguration.model_validate(model).planner_reasoning_effort == "medium"


@pytest.mark.parametrize("value", ["minimal", "max", "HIGH", "", None])
def test_planner_reasoning_effort_rejects_unknown_values(
    deployment_file: Path, value: object
) -> None:
    model = inspect_configuration(deployment_file).configuration.model.model_dump()
    model["planner_reasoning_effort"] = value
    with pytest.raises(ValidationError):
        ModelConfiguration.model_validate(model)


@pytest.mark.parametrize("effort", ["none", "low", "medium", "high", "xhigh"])
def test_worker_reasoning_effort_accepts_supported_values(
    deployment_file: Path, effort: str
) -> None:
    model = inspect_configuration(deployment_file).configuration.model.model_dump()
    model["worker_reasoning_effort"] = effort
    assert ModelConfiguration.model_validate(model).worker_reasoning_effort == effort


def test_worker_reasoning_effort_defaults_to_none(deployment_file: Path) -> None:
    model = inspect_configuration(deployment_file).configuration.model.model_dump()
    del model["worker_reasoning_effort"]
    assert ModelConfiguration.model_validate(model).worker_reasoning_effort == "none"


@pytest.mark.parametrize("value", ["minimal", "max", "HIGH", "", None])
def test_worker_reasoning_effort_rejects_unknown_values(
    deployment_file: Path, value: object
) -> None:
    model = inspect_configuration(deployment_file).configuration.model.model_dump()
    model["worker_reasoning_effort"] = value
    with pytest.raises(ValidationError):
        ModelConfiguration.model_validate(model)


@pytest.mark.parametrize("effort", ["none", "off", "low", "high", "xhigh"])
def test_qwen_reasoning_effort_accepts_documented_values(
    deployment_file: Path, effort: str
) -> None:
    model = inspect_configuration(deployment_file).configuration.model.model_dump()
    model.update(
        reasoning_effort_placement="qwen_chat_template",
        planner_reasoning_effort=effort,
        worker_reasoning_effort=effort,
    )
    validated = ModelConfiguration.model_validate(model)
    assert validated.planner_reasoning_effort == effort
    assert validated.worker_reasoning_effort == effort


def test_reasoning_effort_placement_rejects_unsupported_pair(deployment_file: Path) -> None:
    base = inspect_configuration(deployment_file).configuration.model.model_dump()
    qwen = base | {
        "reasoning_effort_placement": "qwen_chat_template",
        "planner_reasoning_effort": "medium",
    }
    with pytest.raises(ValidationError, match="does not support medium"):
        ModelConfiguration.model_validate(qwen)
    top_level = base | {"worker_reasoning_effort": "off"}
    with pytest.raises(ValidationError, match="does not support off"):
        ModelConfiguration.model_validate(top_level)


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


def test_shared_origin_selects_lab_by_target_path() -> None:
    inspection = inspect_configuration(ROOT / "config/deployment.live.example.toml")
    assert [lab.lab_id for lab in inspection.labs] == [
        "sql-lab1-admin",
        "sql-lab2-level1",
        "sql-lab3-level3",
        "ssrf-lab5",
    ]
    compose_paths = [
        identity.path
        for identity in inspection.files
        if identity.path.endswith("labs/v1/sqli-levels/docker-compose.yml")
    ]
    assert len(compose_paths) == 1

    expected = {
        "http://172.30.2.10/level1.php": (
            "sql-lab2-level1",
            ("lab2-level1", "lab2-level1-recon"),
        ),
        "http://172.30.2.10/level3.php": (
            "sql-lab3-level3",
            ("lab3-level3", "lab3-level3-recon"),
        ),
    }
    for run_id, (target_url, (lab_id, template_ids)) in enumerate(expected.items(), start=1):
        state = initial_state(
            f"shared-origin-{run_id}",
            RunInputs(target_url=target_url, max_iterations=5, flag_regex="FLAG"),
            inspection,
        )
        assert state.config.lab_id == lab_id
        assert tuple(template.template_id for template in state.config.action_templates) == (
            template_ids
        )


def test_unmatched_shared_origin_path_is_rejected() -> None:
    inspection = inspect_configuration(ROOT / "config/deployment.live.example.toml")
    with pytest.raises(ValueError, match="target path is not registered"):
        initial_state(
            "shared-origin-unmatched",
            RunInputs(
                target_url="http://172.30.2.10/not-reviewed.php",
                max_iterations=5,
                flag_regex="FLAG",
            ),
            inspection,
        )


def test_lab2_selection_cannot_authorize_level3() -> None:
    inspection = inspect_configuration(ROOT / "config/deployment.live.example.toml")
    state = initial_state(
        "shared-origin-policy",
        RunInputs(
            target_url="http://172.30.2.10/level1.php",
            max_iterations=5,
            flag_regex="FLAG",
        ),
        inspection,
    )
    with pytest.raises(PolicyViolation, match="template_request_denied"):
        authorize_action(
            state.config.action_templates[0],
            HTTPRequest(
                kind="http",
                method="GET",
                url="http://172.30.2.10/level3.php?q=test",
                headers={},
            ),
            state.config.target_origin,
            vulnerability_class=VulnerabilityClass.SQLI,
            ssrf_policy=state.config.ssrf,
        )


def test_every_reviewed_lab_has_browser_reconnaissance() -> None:
    for config_name in (
        "deployment.live.example.toml",
        "deployment.negative.example.toml",
    ):
        inspection = inspect_configuration(ROOT / "config" / config_name)
        for lab in inspection.labs:
            assert any(
                template.enabled and template.browser_sequence for template in lab.action_templates
            ), lab.lab_id


def test_reviewed_labs_declare_expected_exploit_hypotheses() -> None:
    for config_name in (
        "deployment.live.example.toml",
        "deployment.negative.example.toml",
    ):
        inspection = inspect_configuration(ROOT / "config" / config_name)
        for lab in inspection.labs:
            classes = {item.value for item in lab.supported_vulnerability_classes}
            assert "sqli" in classes
            if lab.lab_id == "sql-lab2-level1":
                assert "ssrf" not in classes
                assert not lab.ssrf.available
                assert not lab.ssrf.allowed_destinations
                assert not any(
                    template.ssrf_destination_fields for template in lab.action_templates
                )
                continue
            assert "ssrf" in classes
            assert lab.ssrf.available
            assert lab.ssrf.allowed_destinations
            assert any(
                {"sqli", "ssrf"} <= {item.value for item in template.allowed_vulnerability_classes}
                and template.ssrf_destination_fields
                for template in lab.action_templates
                if template.enabled
            )


def test_lab5_compose_uses_internal_network_and_enforcement_health_gate() -> None:
    compose = (ROOT / "labs/v1/ssrf/docker-compose.yml").read_text()
    assert "internal: true" in compose
    assert "172.30.5.0/24" in compose
    assert "172.30.5.10" in compose
    assert "172.30.5.20" in compose
    assert "NET_ADMIN" in compose
    assert "forbidden.invalid" in compose
    assert "redirect-to-forbidden" in compose
    assert "ports:" not in compose


def test_worker_support_is_derived_from_template_capabilities() -> None:
    inspection = inspect_configuration(ROOT / "config/deployment.live.example.toml")
    state = initial_state(
        "worker-compatibility",
        RunInputs(
            target_url="http://172.30.2.10/level1.php",
            max_iterations=5,
            flag_regex="FLAG",
        ),
        inspection,
    )
    templates = {template.template_id: template for template in state.config.action_templates}
    assert template_supports_worker(templates["lab2-level1"], Worker.HTTP)
    assert not template_supports_worker(templates["lab2-level1"], Worker.BROWSER)
    assert template_supports_worker(templates["lab2-level1-recon"], Worker.HTTP)
    assert template_supports_worker(templates["lab2-level1-recon"], Worker.BROWSER)


def test_browser_recon_templates_have_reviewed_passive_assets() -> None:
    live = inspect_configuration(ROOT / "config/deployment.live.example.toml")
    by_lab = {lab.lab_id: lab for lab in live.labs}
    lab1 = next(
        template
        for template in by_lab["sql-lab1-admin"].action_templates
        if template.template_id == "lab1-admin-recon"
    )
    lab3 = next(
        template
        for template in by_lab["sql-lab3-level3"].action_templates
        if template.template_id == "lab3-level3-recon"
    )
    assert {(rule.origin, rule.source.value) for rule in lab1.external_assets} == {
        ("http://fonts.googleapis.com", "stylesheet"),
        ("https://fonts.googleapis.com", "stylesheet"),
        ("http://fonts.gstatic.com", "font"),
        ("https://fonts.gstatic.com", "font"),
    }
    assert {
        "/hms/admin/vendor/bootstrap/css/bootstrap.min.css",
        "/hms/admin/vendor/fontawesome/css/font-awesome.min.css",
        "/hms/admin/assets/css/styles.css",
        "/hms/admin/assets/js/login.js",
        "/hms/admin/vendor/fontawesome/fonts/fontawesome-webfont.woff2",
    } <= {rule.path for rule in lab1.request_rules}
    assert {(rule.origin, rule.source.value) for rule in lab3.external_assets} == {
        ("http://www.goglogo.com", "stylesheet"),
        ("https://www.goglogo.com", "stylesheet"),
        ("http://funnylogo.info", "image"),
        ("https://funnylogo.info", "image"),
    }


def test_shared_origin_paths_must_be_disjoint(deployment_file: Path) -> None:
    deployment_file.write_text(
        deployment_file.read_text().replace(
            'lab_manifests = ["../manifests/labs/example.json"]',
            "lab_manifests = [\n"
            '  "../manifests/labs/sqli-hms-admin.json",\n'
            '  "../manifests/labs/sqli-lab2.json",\n'
            '  "../manifests/labs/sqli-lab3.json",\n'
            "]",
        )
    )
    manifest_path = deployment_file.parent.parent / "manifests/labs/sqli-lab3.json"
    manifest = json.loads(manifest_path.read_text())
    template_data = manifest["action_templates"][0]
    template_data["endpoint_paths"] = ["/level1.php"]
    template_data["request_rules"][0]["path"] = "/level1.php"
    template = ActionTemplate.model_validate(template_data)
    manifest["template_reviews"][0]["template_sha256"] = template.review_digest()
    manifest_path.write_text(json.dumps(manifest))

    with pytest.raises(ValueError, match="duplicate target path for shared origin"):
        inspect_configuration(deployment_file)
