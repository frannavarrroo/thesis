import pytest

from ctf_harness.contracts.labs import ActionTemplate, RequestRule
from ctf_harness.scope import PolicyViolation
from ctf_harness.template_policy import authorize_request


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
