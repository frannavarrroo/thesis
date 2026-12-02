"""Closed-value authorization for reviewed actions and effective requests."""

import re
from urllib.parse import parse_qsl, quote, urlsplit

from ctf_harness.contracts.labs import ActionTemplate
from ctf_harness.contracts.tasks import BrowserAction, ToolSpecification
from ctf_harness.scope import PolicyViolation, scoped_url


def _allowed(encoded: str, rules: dict[str, tuple[str, ...]]) -> bool:
    if re.search(r"%(?![0-9a-fA-F]{2})|[;\x00-\x20\x7f-\uffff]", encoded):
        return False
    try:
        pairs = parse_qsl(
            encoded,
            strict_parsing=True,
            keep_blank_values=True,
            errors="strict",
            max_num_fields=len(rules),
        )
    except ValueError:
        return False
    return (
        len(pairs) == len(rules)
        and len(dict(pairs)) == len(pairs)
        and all(value in rules.get(name, ()) for name, value in pairs)
    )


def authorize_request(
    template: ActionTemplate, method: str, url: str, headers: dict[str, str], body: bytes
) -> None:
    parts = urlsplit(url)
    if quote(parts.path, safe="/%:@!$&'()*+,;=-._~") != parts.path or any(
        key.lower().startswith(("x-http-method", "x-original-", "x-rewrite-", "x-forwarded-"))
        or key.lower() in {"content-encoding", "x-method-override", "forwarded"}
        for key in headers
    ):
        raise PolicyViolation("template_request_denied")
    try:
        form = body.decode("ascii")
    except UnicodeDecodeError:
        raise PolicyViolation("template_request_denied") from None
    if body:
        types = [value.lower() for key, value in headers.items() if key.lower() == "content-type"]
        if types != ["application/x-www-form-urlencoded"]:
            raise PolicyViolation("template_request_denied")
    if not any(
        rule.method == method
        and rule.path == parts.path
        and _allowed(parts.query, rule.query)
        and _allowed(form, rule.form)
        for rule in template.request_rules
    ):
        raise PolicyViolation("template_request_denied")


def authorize_action(template: ActionTemplate, spec: ToolSpecification, origin: str) -> None:
    if isinstance(spec, BrowserAction):
        if not template.browser_sequence or spec.steps != template.browser_sequence:
            raise PolicyViolation("template_browser_denied")
        for step in spec.steps:
            if step.operation == "navigate":
                url = scoped_url(step.value or origin, "GET", origin)
                authorize_request(template, "GET", url, {}, b"")
    else:
        if any(
            key.lower() not in {"accept", "content-type", "cookie", "host"} for key in spec.headers
        ):
            raise PolicyViolation("template_header_denied")
        url = scoped_url(spec.url, spec.method, origin)
        authorize_request(template, spec.method, url, spec.headers, (spec.body or "").encode())
