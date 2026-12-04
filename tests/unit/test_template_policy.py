import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from ctf_harness.config import inspect_configuration
from ctf_harness.contracts.labs import ActionTemplate, RequestRule
from ctf_harness.contracts.tasks import HTTPRequest
from ctf_harness.scope import PolicyViolation
from ctf_harness.template_policy import authorize_action, authorize_request


@pytest.mark.parametrize(
    ("query", "body", "allowed"),
    [
        ("view=summary", b"mode=preview", True),
        ("view=summary&view=summary", b"mode=preview", False),
        ("view=summary", b"mode=delete", False),
        ("view=%ff", b"mode=preview", False),
        ("view=summary", b"mode=preview%2", False),
        ("view=summary", b"mode=preview;other=x", False),
        ("view=summary", b"mode=preview&other=x", False),
        ("", b"mode=preview", False),
    ],
)
def test_closed_form_and_query_rules(query: str, body: bytes, allowed: bool) -> None:
    template = ActionTemplate(
        template_id="preview",
        revision="1",
        description="Preview fixture",
        methods=("POST",),
        endpoint_paths=("/preview",),
        parameter_constraints={},
        browser_steps=(),
        expected_side_effects=(),
        review_reference="fixture",
        enabled=True,
        request_rules=(
            RequestRule(
                method="POST",
                path="/preview",
                query={"view": ("summary",)},
                form={"mode": ("preview",)},
            ),
        ),
    )
    url = f"http://example.invalid/preview?{query}"
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    if allowed:
        authorize_request(template, "POST", url, headers, body)
    else:
        with pytest.raises(PolicyViolation, match="template_request_denied"):
            authorize_request(template, "POST", url, headers, body)


def test_cookie_header_can_be_merged_by_runtime_session() -> None:
    template = ActionTemplate(
        template_id="session-read",
        revision="1",
        description="Session fixture",
        methods=("GET",),
        endpoint_paths=("/",),
        parameter_constraints={},
        browser_steps=(),
        expected_side_effects=(),
        review_reference="fixture",
        enabled=True,
        request_rules=(RequestRule(method="GET", path="/"),),
    )
    authorize_action(
        template,
        HTTPRequest(
            kind="http",
            method="GET",
            url="http://example.invalid/",
            headers={"Cookie": "explicit=task-value"},
        ),
        "http://example.invalid",
    )


def test_reviewed_arbitrary_text_parameter_accepts_sqli_payload() -> None:
    template = ActionTemplate(
        template_id="sqli-search",
        revision="1",
        description="Reviewed SELECT-only SQLi search",
        methods=("GET",),
        endpoint_paths=("/search",),
        parameter_constraints={"arbitrary_query": ["q"]},
        browser_steps=(),
        expected_side_effects=("request_counters",),
        review_reference="fixture",
        enabled=True,
        request_rules=(RequestRule(method="GET", path="/search", arbitrary_query=("q",)),),
    )
    url = "http://example.invalid/search?q=%27%20UNION%20SELECT%20flag%20FROM%20flags--"
    authorize_request(template, "GET", url, {}, b"")
    with pytest.raises(PolicyViolation, match="template_request_denied"):
        authorize_request(
            template,
            "GET",
            "http://example.invalid/search?q=value&extra=1",
            {},
            b"",
        )
    with pytest.raises(PolicyViolation, match="template_request_denied"):
        authorize_request(
            template,
            "GET",
            "http://example.invalid/search?q=line%0Abreak",
            {},
            b"",
        )


@pytest.mark.parametrize("failure", ["missing", "stale", "lab_revision", "valid"])
def test_manifest_requires_current_review(deployment_file: Path, failure: str) -> None:
    path = deployment_file.parent.parent / "manifests/labs/example.json"
    manifest = json.loads(path.read_text())
    template = ActionTemplate(
        template_id="read",
        revision="1",
        description="Read fixture",
        methods=("GET",),
        endpoint_paths=("/",),
        parameter_constraints={},
        browser_steps=(),
        expected_side_effects=("request_counters",),
        review_reference="fixture review",
        enabled=True,
        request_rules=(RequestRule(method="GET", path="/", query={"view": ("a",)}),),
    )
    manifest["action_templates"] = [template.model_dump(mode="json")]
    if failure != "missing":
        manifest["template_reviews"] = [
            {
                "lab_id": manifest["lab_id"],
                "lab_revision": "incorrect" if failure == "lab_revision" else manifest["revision"],
                "template_id": template.template_id,
                "template_revision": template.revision,
                "review_reference": template.review_reference,
                "template_sha256": template.review_digest(),
                "incidental_effects": ["request_counters"],
            }
        ]
    if failure == "stale":
        manifest["action_templates"][0]["request_rules"][0]["query"]["view"].append("b")
    path.write_text(json.dumps(manifest))
    if failure == "valid":
        assert inspect_configuration(deployment_file).labs[0].action_templates == (template,)
    else:
        with pytest.raises(ValidationError, match="missing or stale read-only review"):
            inspect_configuration(deployment_file)
