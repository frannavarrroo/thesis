"""Canonical ST-08 action and material-context fingerprints."""

import base64
import hashlib
import json
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlsplit

from ctf_harness.contracts.run import RunState
from ctf_harness.contracts.session import SessionContextSnapshot
from ctf_harness.contracts.tasks import (
    BrowserAction,
    HTTPRequest,
    TaskRecord,
    ToolSpecification,
)
from ctf_harness.scope import PolicyViolation, safe_url, scoped_url


@dataclass(frozen=True)
class ContextFingerprint:
    digest: str
    evidence_ids: tuple[str, ...]
    canonical: dict[str, object]


@dataclass(frozen=True)
class ActionFingerprint:
    digest: str
    identity_digest: str
    canonical: dict[str, object]


def canonical_bytes(value: object) -> bytes:
    """Sort object keys recursively while preserving string bytes and array order."""
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def _digest(value: object) -> str:
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def _fields(value: str) -> list[str]:
    if not value:
        return []
    try:
        return sorted({name for name, _ in parse_qsl(value, keep_blank_values=True)})
    except ValueError:
        return ["<invalid>"]


def _endpoint(value: str, method: str, origin: str) -> tuple[str, str | None]:
    try:
        return scoped_url(value, method, origin), None
    except PolicyViolation as error:
        return safe_url(value), str(error)


def _context_evidence(state: RunState, task: TaskRecord) -> tuple[str, ...]:
    changed = {
        str(event.details["evidence_id"])
        for event in state.execution_events
        if event.kind == "session_context_change"
        and isinstance(event.details.get("evidence_id"), str)
    }
    return tuple(
        sorted(
            {
                *task.proposal.evidence_dependencies,
                *task.proposal.retry_evidence,
                *changed,
            }
        )
    )


def fingerprint_context(
    state: RunState,
    task: TaskRecord,
    snapshot: SessionContextSnapshot,
) -> ContextFingerprint:
    evidence_ids = _context_evidence(state, task)
    by_id = {item.evidence_id: item for item in state.evidence_index}
    try:
        evidence = [
            {
                "evidence_id": evidence_id,
                "content_hash": by_id[evidence_id].content_hash,
                "kind": by_id[evidence_id].kind,
                "media_type": by_id[evidence_id].media_type,
                "truncated": by_id[evidence_id].truncated,
            }
            for evidence_id in evidence_ids
        ]
    except KeyError:
        raise ValueError("unresolved context evidence") from None
    canonical: dict[str, object] = {
        "format": "st08-context-v1",
        "target_origin": state.config.target_origin,
        "session_context_id": snapshot.session_context_id,
        "session_version": snapshot.version,
        "session_digest": snapshot.digest,
        "evidence": evidence,
    }
    return ContextFingerprint(
        digest=_digest(canonical),
        evidence_ids=evidence_ids,
        canonical=canonical,
    )


def _http_action(
    task: TaskRecord,
    specification: HTTPRequest,
    origin: str,
) -> dict[str, object]:
    endpoint, normalization_error = _endpoint(specification.url, specification.method, origin)
    parts = urlsplit(endpoint)
    form_fields: list[str] = []
    content_type = next(
        (value for key, value in specification.headers.items() if key.lower() == "content-type"),
        "",
    )
    if (
        specification.body is not None
        and content_type.partition(";")[0].strip().lower() == "application/x-www-form-urlencoded"
    ):
        form_fields = _fields(specification.body)
    return {
        "kind": "http",
        "template_id": task.proposal.template_id,
        "template_revision": task.proposal.template_revision,
        "method": specification.method,
        "normalized_endpoint": endpoint,
        "normalization_error": normalization_error,
        "injection_location": {
            "input_keys": sorted(task.proposal.inputs),
            "query_fields": _fields(parts.query),
            "form_fields": form_fields,
        },
        "headers": specification.headers,
        "body_base64": base64.b64encode((specification.body or "").encode("utf-8")).decode("ascii"),
        "inputs": task.proposal.inputs,
    }


def _browser_action(
    task: TaskRecord,
    specification: BrowserAction,
    origin: str,
) -> dict[str, object]:
    steps: list[dict[str, object]] = []
    endpoints: list[str] = []
    located: list[dict[str, object]] = []
    for index, step in enumerate(specification.steps):
        item = step.model_dump(mode="json")
        if step.operation == "navigate":
            endpoint, normalization_error = _endpoint(step.value or origin, "GET", origin)
            item["normalized_endpoint"] = endpoint
            item["normalization_error"] = normalization_error
            endpoints.append(endpoint)
        if step.operation in {"fill", "click"}:
            located.append(
                {
                    "index": index,
                    "operation": step.operation,
                    "selector": step.selector,
                }
            )
        steps.append(item)
    return {
        "kind": "browser",
        "template_id": task.proposal.template_id,
        "template_revision": task.proposal.template_revision,
        "browser_action_type": "sequence",
        "steps": steps,
        "normalized_endpoints": endpoints,
        "injection_location": {
            "input_keys": sorted(task.proposal.inputs),
            "operations": located,
        },
        "inputs": task.proposal.inputs,
    }


def canonical_action(
    task: TaskRecord,
    specification: ToolSpecification,
    origin: str,
    *,
    context_digest: str,
    context_version: int,
) -> dict[str, object]:
    if isinstance(specification, HTTPRequest):
        action = _http_action(task, specification, origin)
    else:
        action = _browser_action(task, specification, origin)
    return {
        "format": "st08-action-v1",
        "action": action,
        "context": {
            "version": context_version,
            "fingerprint": context_digest,
        },
    }


def fingerprint_action(
    task: TaskRecord,
    specification: ToolSpecification,
    origin: str,
    *,
    context_digest: str,
    context_version: int,
) -> ActionFingerprint:
    canonical = canonical_action(
        task,
        specification,
        origin,
        context_digest=context_digest,
        context_version=context_version,
    )
    identity = {
        "format": "st08-action-identity-v1",
        "action": canonical["action"],
    }
    return ActionFingerprint(
        digest=_digest(canonical),
        identity_digest=_digest(identity),
        canonical=canonical,
    )
