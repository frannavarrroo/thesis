"""Closed-value authorization for reviewed actions and effective requests."""

import re
from urllib.parse import parse_qsl, quote, urlsplit

from ctf_harness.contracts.enums import Worker
from ctf_harness.contracts.labs import ActionTemplate
from ctf_harness.contracts.tasks import BrowserAction, ToolSpecification
from ctf_harness.scope import PolicyViolation, scoped_url


def _allowed(
    encoded: str,
    rules: dict[str, tuple[str, ...]],
    arbitrary: tuple[str, ...],
) -> bool:
    if re.search(r"%(?![0-9a-fA-F]{2})|[;\x00-\x20\x7f-\uffff]", encoded):
        return False
    try:
        pairs = parse_qsl(
            encoded,
            strict_parsing=True,
            keep_blank_values=True,
            errors="strict",
            max_num_fields=len(rules) + len(arbitrary),
        )
    except ValueError:
        return False
    names = {name for name, _ in pairs}
    if (
        len(pairs) != len(rules) + len(arbitrary)
        or len(dict(pairs)) != len(pairs)
        or names != set(rules) | set(arbitrary)
    ):
        return False
    arbitrary_names = set(arbitrary)
    return all(
        (
            value in rules[name]
            if name in rules
            else name in arbitrary_names
            and len(value) <= 4096
            and not any(char in value for char in "\x00\r\n")
        )
        for name, value in pairs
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
        and _allowed(parts.query, rule.query, rule.arbitrary_query)
        and _allowed(form, rule.form, rule.arbitrary_form)
        for rule in template.request_rules
    ):
        raise PolicyViolation("template_request_denied")


def template_supports_worker(template: ActionTemplate, worker: Worker) -> bool:
    if worker == Worker.HTTP:
        return bool(template.request_rules)
    return bool(template.browser_sequence)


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
