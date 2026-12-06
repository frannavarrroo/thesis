from pathlib import Path
from typing import cast

import pytest
from pydantic import TypeAdapter, ValidationError

from ctf_harness.config import inspect_configuration
from ctf_harness.contracts.enums import BrowserAssetSource
from ctf_harness.contracts.labs import (
    ActionTemplate,
    ExternalAssetRule,
    LabManifest,
    RequestRule,
    SSRFPolicy,
    normalize_http_destination,
    normalize_origin,
)
from ctf_harness.contracts.run import RunInputs, RunState, initial_state
from ctf_harness.contracts.tasks import (
    PlannerDecision,
    PlannerDecisionOutput,
    PlanTask,
    TaskExhausted,
    WorkerPreparation,
    WorkerPreparationOutput,
    WorkerResult,
    WorkerResultOutput,
)

planner_adapter = TypeAdapter(cast(type[PlanTask | TaskExhausted], PlannerDecision))


def test_initial_state_and_round_trip(deployment_file: Path) -> None:
    state = initial_state(
        "run-1",
        RunInputs(
            target_url="http://example.invalid:8080/search?q=x#part",
            max_iterations=5,
            flag_regex=r"FLAG\{.+\}",
        ),
        inspect_configuration(deployment_file),
    )
    assert RunState.model_validate_json(state.model_dump_json()) == state
    assert state.iterations_used == state.requests_started == 0
    assert state.tasks == ()
    assert state.evidence_index == ()
    assert state.execution_events == ()
    assert state.objective is None
    assert state.active_task_id is None
    assert state.last_worker_result is None
    assert state.termination_reason is None
    assert state.phase.value == "reconnaissance"
    assert state.status.value == "running"
    assert state.config.target_origin == "http://example.invalid:8080"


@pytest.mark.parametrize("value", [True, False, 0, -1, 1.5, "5"])
def test_iterations_are_strict_positive_integers(value: object) -> None:
    with pytest.raises(ValidationError):
        RunInputs.model_validate(
            {"target_url": "http://example.invalid", "max_iterations": value, "flag_regex": "flag"}
        )


@pytest.mark.parametrize(
    "url",
    [
        "ftp://example.invalid",
        "http:///path",
        "http://a:b@host",
        "http://host:invalid",
        "http://host:0",
    ],
)
def test_invalid_target_urls(url: str) -> None:
    with pytest.raises(ValidationError):
        RunInputs(target_url=url, max_iterations=1, flag_regex="flag")


@pytest.mark.parametrize(
    ("url", "origin"),
    [
        ("HTTP://EXAMPLE.invalid:80/path?q=x", "http://example.invalid"),
        ("https://example.invalid:443/", "https://example.invalid"),
        ("http://[::1]:8080/", "http://[::1]:8080"),
    ],
)
def test_origin_normalization(url: str, origin: str) -> None:
    assert normalize_origin(url) == origin


def test_unregistered_origin_cannot_initialize(deployment_file: Path) -> None:
    with pytest.raises(ValueError, match="not registered"):
        initial_state(
            "run-1",
            RunInputs(target_url="http://other.invalid", max_iterations=1, flag_regex="flag"),
            inspect_configuration(deployment_file),
        )


@pytest.mark.parametrize(
    "protected",
    ["iterations_used", "requests_started", "config", "termination_reason", "evidence_index"],
)
def test_node_outputs_cannot_supply_protected_state(protected: str) -> None:
    with pytest.raises(ValidationError):
        planner_adapter.validate_python(
            {
                "kind": "task_exhausted",
                "reasoning": "No useful template remains.",
                "reason": "done",
                protected: 0,
            }
        )
    with pytest.raises(ValidationError):
        WorkerPreparation.model_validate(
            {
                "task_id": "task-1",
                "tool": {
                    "kind": "http",
                    "method": "GET",
                    "url": "http://example.invalid",
                    "headers": {},
                },
                protected: 0,
            }
        )
    with pytest.raises(ValidationError):
        WorkerResult.model_validate(
            {
                "task_id": "task-1",
                "assessment": "negative",
                "evidence_basis": "no_change",
                "evidence_ids": [],
                "explanation": "no result",
                protected: 0,
            }
        )


def test_invalid_worker_and_multiple_tool_calls_rejected() -> None:
    with pytest.raises(ValidationError):
        WorkerPreparation.model_validate({"task_id": "task-1", "tool": []})
    with pytest.raises(ValidationError):
        planner_adapter.validate_python({"kind": "unknown"})
    with pytest.raises(ValidationError):
        WorkerResult.model_validate(
            {
                "task_id": "task-6",
                "assessment": "negative",
                "evidence_basis": "no_change",
                "evidence_ids": ["evidence-1"],
                "explanation": "no_results_from_union_select",
                "observation_spans": [935, 986],
            }
        )
    with pytest.raises(ValidationError, match="positive assessment requires"):
        WorkerResult.model_validate(
            {
                "task_id": "task-1",
                "assessment": "positive",
                "evidence_basis": "reflection_only",
                "evidence_ids": ["evidence-1"],
                "explanation": "payload_reflected",
                "observation_spans": [],
            }
        )
    positive = WorkerResult.model_validate(
        {
            "task_id": "task-1",
            "assessment": "positive",
            "evidence_basis": "result_data",
            "evidence_ids": ["evidence-1"],
            "explanation": "evaluated_marker_visible",
            "observation_spans": [],
        }
    )
    assert positive.assessment.value == "positive"


def test_strict_worker_preparation_wire_shape_converts_to_nested_domain() -> None:
    output = WorkerPreparationOutput.model_validate(
        {
            "task_id": "task-1",
            "tool": {
                "kind": "http",
                "method": "POST",
                "url": "http://example.invalid/login",
                "headers": [{"name": "Content-Type", "value": "application/json"}],
                "body": "{}",
                "steps": [],
            },
        }
    )
    prepared = output.to_preparation()
    assert prepared.tool.kind == "http"
    assert prepared.tool.headers == {"Content-Type": "application/json"}
    with pytest.raises(ValidationError):
        WorkerPreparationOutput.model_validate(
            {
                "body": None,
                "headers": {},
                "task_id": "task-1",
                "tool": {
                    "kind": "http",
                    "method": "GET",
                    "url": "http://example.invalid",
                },
            }
        )


def test_strict_worker_result_wire_shape_converts_to_domain() -> None:
    output = WorkerResultOutput.model_validate(
        {
            "task_id": "task-1",
            "assessment": "negative",
            "evidence_basis": "reflection_only",
            "evidence_ids": ["evidence-1"],
            "observation_spans": [
                {
                    "evidence_id": "evidence-1",
                    "start": 0,
                    "end": 4,
                    "offset_unit": "character",
                }
            ],
            "explanation": "payload_reflected",
        }
    )
    result = output.to_result()
    assert result.evidence_basis.value == "reflection_only"
    assert result.observation_spans[0].end == 4


def test_valid_task_proposal_and_tool_round_trip() -> None:
    decision = planner_adapter.validate_python(
        {
            "kind": "task",
            "reasoning": "  Inspect the target path with the enabled read template.  ",
            "phase": "reconnaissance",
            "transition_reason": "initial inspection",
            "objective": "inspect home page",
            "task": {
                "worker": "HTTPWorker",
                "vulnerability_class": "reconnaissance",
                "template_id": "home-read",
                "template_revision": "1",
                "inputs": {"path": "/"},
                "evidence_dependencies": [],
            },
        }
    )
    assert decision.reasoning == "Inspect the target path with the enabled read template."
    assert planner_adapter.validate_json(planner_adapter.dump_json(decision)) == decision
    prepared = WorkerPreparation.model_validate(
        {
            "task_id": "task-1",
            "tool": {
                "kind": "http",
                "method": "GET",
                "url": "http://example.invalid",
                "headers": {},
            },
        }
    )
    assert WorkerPreparation.model_validate_json(prepared.model_dump_json()) == prepared


@pytest.mark.parametrize(
    "payload",
    [
        {"kind": "task_exhausted", "reason": "done"},
        {"kind": "task_exhausted", "reasoning": "", "reason": "done"},
        {"kind": "task_exhausted", "reasoning": "   ", "reason": "done"},
        {
            "kind": "task",
            "reasoning": "",
            "phase": "reconnaissance",
            "transition_reason": "initial inspection",
            "objective": "inspect home page",
            "task": {
                "worker": "HTTPWorker",
                "vulnerability_class": "reconnaissance",
                "template_id": "home-read",
                "template_revision": "1",
                "inputs": {"path": "/"},
                "evidence_dependencies": [],
            },
        },
    ],
)
def test_planner_decision_requires_nonblank_reasoning(payload: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        planner_adapter.validate_python(payload)


def test_planner_structured_output_exposes_flat_decision() -> None:
    output = PlannerDecisionOutput.model_validate(
        {
            "decision": {
                "kind": "task_exhausted",
                "reasoning": "No useful template remains.",
                "reason": "done",
            },
        }
    )
    assert output.decision.model_dump_json() == (
        '{"kind":"task_exhausted","reasoning":"No useful template remains.","reason":"done"}'
    )


def test_flag_expression_is_not_trimmed() -> None:
    inputs = RunInputs(target_url="http://example.invalid", max_iterations=1, flag_regex=" flag ")
    assert inputs.flag_regex == " flag "


def test_lab_duplicates_and_unresolved_procedures(deployment_file: Path) -> None:
    manifest = inspect_configuration(deployment_file).labs[0].model_dump(mode="json")
    manifest["procedures"].append(manifest["procedures"][0])
    with pytest.raises(ValidationError, match="duplicate manifest ID"):
        LabManifest.model_validate(manifest)
    manifest["procedures"] = []
    with pytest.raises(ValidationError, match="unresolved procedure"):
        LabManifest.model_validate(manifest)


def test_external_asset_rules_require_origins_and_unique_sources() -> None:
    with pytest.raises(ValidationError, match="must not contain a path"):
        ExternalAssetRule(
            origin="http://assets.invalid/style.css",
            source=BrowserAssetSource.STYLESHEET,
        )
    rule = ExternalAssetRule(
        origin="http://assets.invalid",
        source=BrowserAssetSource.STYLESHEET,
    )
    with pytest.raises(ValidationError, match="duplicate external asset rule"):
        ActionTemplate(
            template_id="external",
            revision="1",
            description="external fixture",
            methods=("GET",),
            endpoint_paths=("/",),
            parameter_constraints={},
            browser_steps=(),
            expected_side_effects=("request_counters",),
            review_reference="fixture",
            enabled=True,
            request_rules=(RequestRule(method="GET", path="/"),),
            external_assets=(rule, rule),
        )


def test_ssrf_availability_requires_enforcement(deployment_file: Path) -> None:
    manifest = inspect_configuration(deployment_file).labs[0].model_dump(mode="json")
    manifest["ssrf"]["available"] = True
    with pytest.raises(ValidationError, match="enforcement"):
        LabManifest.model_validate(manifest)


def test_ssrf_destinations_are_exact_normalized_urls() -> None:
    assert (
        normalize_http_destination("HTTP://Example.INVALID:80/flag?mode=full")
        == "http://example.invalid/flag?mode=full"
    )
    with pytest.raises(ValidationError, match="fragments"):
        SSRFPolicy(
            available=True,
            allowed_destinations=("http://example.invalid/flag#part",),
            enforcement_procedure_id="fixture",
        )
    with pytest.raises(ValidationError, match="availability"):
        SSRFPolicy(
            available=False,
            allowed_destinations=("http://example.invalid/flag",),
            enforcement_procedure_id="fixture",
        )
