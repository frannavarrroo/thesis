import json
from pathlib import Path
from urllib.parse import urlencode

import pytest
from pydantic import ValidationError

from ctf_harness.config import inspect_configuration
from ctf_harness.contracts.enums import VulnerabilityClass, Worker
from ctf_harness.contracts.labs import ActionTemplate, RequestRule, SSRFPolicy
from ctf_harness.contracts.tasks import HTTPRequest, TaskProposal
from ctf_harness.scope import PolicyViolation
from ctf_harness.template_policy import (
    authorize_action,
    authorize_request,
    authorize_task_proposal,
)

NO_SSRF = SSRFPolicy(
    available=False,
    allowed_destinations=(),
    enforcement_procedure_id=None,
)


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


def test_empty_fixed_form_field_must_be_serialized() -> None:
    template = ActionTemplate(
        template_id="login",
        revision="1",
        description="Login fixture",
        methods=("POST",),
        endpoint_paths=("/login",),
        parameter_constraints={},
        browser_steps=(),
        expected_side_effects=(),
        review_reference="fixture",
        enabled=True,
        request_rules=(
            RequestRule(
                method="POST",
                path="/login",
                form={"submit": ("",)},
                arbitrary_form=("username", "password"),
            ),
        ),
    )
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    authorize_request(
        template,
        "POST",
        "http://example.invalid/login",
        headers,
        b"username=admin&password=x&submit=",
    )
    with pytest.raises(PolicyViolation, match="template_request_denied"):
        authorize_request(
            template,
            "POST",
            "http://example.invalid/login",
            headers,
            b"username=admin&password=x",
        )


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
        allowed_vulnerability_classes=(VulnerabilityClass.RECONNAISSANCE,),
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
        vulnerability_class=VulnerabilityClass.RECONNAISSANCE,
        ssrf_policy=NO_SSRF,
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
        allowed_vulnerability_classes=(VulnerabilityClass.RECONNAISSANCE,),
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


def test_cross_class_probe_is_checked_only_for_ssrf_destinations() -> None:
    destination = "http://flag-service/flag"
    policy = SSRFPolicy(
        available=True,
        allowed_destinations=(destination,),
        enforcement_procedure_id="ssrf-enforcement",
    )
    template = ActionTemplate(
        template_id="proxy",
        revision="1",
        description="Class-neutral proxy probe",
        methods=("POST",),
        endpoint_paths=("/proxy.php",),
        parameter_constraints={"arbitrary_form": ["url"]},
        browser_steps=(),
        expected_side_effects=("request_counters",),
        review_reference="fixture",
        enabled=True,
        request_rules=(RequestRule(method="POST", path="/proxy.php", arbitrary_form=("url",)),),
        allowed_vulnerability_classes=(
            VulnerabilityClass.SQLI,
            VulnerabilityClass.SSRF,
        ),
        ssrf_destination_fields=("url",),
    )

    def proposal(
        vulnerability_class: VulnerabilityClass,
        value: str,
    ) -> TaskProposal:
        return TaskProposal(
            worker=Worker.HTTP,
            vulnerability_class=vulnerability_class,
            template_id=template.template_id,
            template_revision=template.revision,
            inputs={"url": value},
            evidence_dependencies=(),
        )

    authorize_task_proposal(
        template,
        proposal(VulnerabilityClass.SQLI, "' UNION SELECT 1 -- -"),
        policy,
    )
    authorize_task_proposal(
        template,
        proposal(VulnerabilityClass.SSRF, destination),
        policy,
    )
    with pytest.raises(PolicyViolation, match="ssrf_destination_denied"):
        authorize_task_proposal(
            template,
            proposal(VulnerabilityClass.SSRF, "http://forbidden.invalid/"),
            policy,
        )
    with pytest.raises(PolicyViolation, match="template_vulnerability_denied"):
        authorize_task_proposal(
            template,
            proposal(VulnerabilityClass.RECONNAISSANCE, destination),
            policy,
        )


def test_prepared_ssrf_request_cannot_substitute_forbidden_destination() -> None:
    destination = "http://flag-service/flag"
    policy = SSRFPolicy(
        available=True,
        allowed_destinations=(destination,),
        enforcement_procedure_id="ssrf-enforcement",
    )
    template = ActionTemplate(
        template_id="proxy",
        revision="1",
        description="Class-neutral proxy probe",
        methods=("POST",),
        endpoint_paths=("/proxy.php",),
        parameter_constraints={"arbitrary_form": ["url"]},
        browser_steps=(),
        expected_side_effects=("request_counters",),
        review_reference="fixture",
        enabled=True,
        request_rules=(RequestRule(method="POST", path="/proxy.php", arbitrary_form=("url",)),),
        allowed_vulnerability_classes=(
            VulnerabilityClass.SQLI,
            VulnerabilityClass.SSRF,
        ),
        ssrf_destination_fields=("url",),
    )
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    valid = HTTPRequest(
        kind="http",
        method="POST",
        url="http://example.invalid/proxy.php",
        headers=headers,
        body=urlencode({"url": destination}),
    )
    authorize_action(
        template,
        valid,
        "http://example.invalid",
        vulnerability_class=VulnerabilityClass.SSRF,
        ssrf_policy=policy,
    )

    forbidden = valid.model_copy(update={"body": urlencode({"url": "http://forbidden.invalid/"})})
    with pytest.raises(PolicyViolation, match="ssrf_destination_denied"):
        authorize_action(
            template,
            forbidden,
            "http://example.invalid",
            vulnerability_class=VulnerabilityClass.SSRF,
            ssrf_policy=policy,
        )

    sql_payload = valid.model_copy(update={"body": urlencode({"url": "' OR 1=1 -- -"})})
    authorize_action(
        template,
        sql_payload,
        "http://example.invalid",
        vulnerability_class=VulnerabilityClass.SQLI,
        ssrf_policy=policy,
    )
