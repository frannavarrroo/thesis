"""ST-08 canonical action and material-context fingerprint acceptance."""

from datetime import UTC, datetime
from pathlib import Path

from pydantic import JsonValue

from ctf_harness.config import inspect_configuration
from ctf_harness.contracts.enums import Phase, Worker
from ctf_harness.contracts.evidence import EvidenceMetadata
from ctf_harness.contracts.run import RunInputs, RunState, initial_state
from ctf_harness.contracts.tasks import (
    BrowserAction,
    BrowserStep,
    HTTPRequest,
    TaskProposal,
    TaskRecord,
)
from ctf_harness.fingerprints import (
    canonical_bytes,
    fingerprint_action,
    fingerprint_context,
)
from ctf_harness.sessions import RunCookieJar, empty_session_context


def fresh(deployment_file: Path) -> RunState:
    return initial_state(
        "run-1",
        RunInputs(
            target_url="http://example.invalid:8080",
            max_iterations=20,
            flag_regex="FLAG",
        ),
        inspect_configuration(deployment_file),
    )


def task(*, inputs: dict[str, JsonValue] | None = None, revision: str = "1") -> TaskRecord:
    return TaskRecord(
        task_id="task-1",
        creation_iteration=1,
        phase=Phase.RECONNAISSANCE,
        objective="fingerprint fixture",
        proposal=TaskProposal(
            worker=Worker.HTTP,
            vulnerability_class="sqli",
            template_id="fixture-read",
            template_revision=revision,
            inputs=inputs or {},
            evidence_dependencies=(),
        ),
    )


def http_action(body: str = "view=summary&mode=preview") -> HTTPRequest:
    return HTTPRequest(
        kind="http",
        method="POST",
        url="http://EXAMPLE.invalid:8080/preview?view=summary#ignored",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        body=body,
    )


def action_digest(
    current: TaskRecord,
    specification: HTTPRequest | BrowserAction,
    *,
    context_digest: str = "0" * 64,
    context_version: int = 1,
) -> str:
    return fingerprint_action(
        current,
        specification,
        "http://example.invalid:8080",
        context_digest=context_digest,
        context_version=context_version,
    ).digest


def test_canonical_bytes_sort_keys_without_reordering_values() -> None:
    assert canonical_bytes({"b": [2, 1], "a": {"y": 1, "x": 2}}) == (
        b'{"a":{"x":2,"y":1},"b":[2,1]}'
    )


def test_equivalent_http_object_ordering_matches() -> None:
    first = task(inputs={"payload": "' OR 1=1", "path": "/preview"})
    second = task(inputs={"path": "/preview", "payload": "' OR 1=1"})
    assert action_digest(first, http_action()) == action_digest(second, http_action())


def test_action_identity_is_independent_of_context() -> None:
    current = task(inputs={"payload": "value"})
    first = fingerprint_action(
        current,
        http_action(),
        "http://example.invalid:8080",
        context_digest="0" * 64,
        context_version=1,
    )
    second = fingerprint_action(
        current,
        http_action(),
        "http://example.invalid:8080",
        context_digest="1" * 64,
        context_version=2,
    )
    assert first.identity_digest == second.identity_digest
    assert first.digest != second.digest


def test_materially_different_http_actions_differ() -> None:
    baseline = action_digest(task(inputs={"payload": "a"}), http_action())
    assert action_digest(task(inputs={"payload": "b"}), http_action()) != baseline
    assert action_digest(task(inputs={"payload": "a"}), http_action("view=x")) != baseline
    assert (
        action_digest(
            task(inputs={"payload": "a"}),
            http_action().model_copy(
                update={"url": "http://example.invalid:8080/other?view=summary"}
            ),
        )
        != baseline
    )
    assert (
        action_digest(
            task(inputs={"payload": "a"}),
            http_action().model_copy(update={"method": "GET", "body": None}),
        )
        != baseline
    )
    assert action_digest(task(inputs={"payload": "a"}, revision="2"), http_action()) != baseline


def test_browser_step_order_and_values_are_exact() -> None:
    current = task(inputs={"payload": "value"})
    baseline = BrowserAction(
        kind="browser",
        steps=(
            BrowserStep(
                operation="fill",
                selector="#q",
                value="first",
            ),
            BrowserStep(operation="click", selector="#go"),
        ),
    )
    original = action_digest(current, baseline)
    reordered = baseline.model_copy(update={"steps": tuple(reversed(baseline.steps))})
    changed = baseline.model_copy(
        update={
            "steps": (
                baseline.steps[0].model_copy(update={"value": "second"}),
                baseline.steps[1],
            )
        }
    )
    assert action_digest(current, reordered) != original
    assert action_digest(current, changed) != original


def test_context_includes_session_digest_and_prerequisite_evidence(
    deployment_file: Path,
) -> None:
    state = fresh(deployment_file)
    jar = RunCookieJar("session:test", state.config.target_origin)
    empty = fingerprint_context(state, task(), jar.snapshot())
    jar.update_from_set_cookie(
        state.config.target_origin + "/login",
        ("session=SECRET; Path=/",),
    )
    changed = fingerprint_context(state, task(), jar.snapshot())
    assert changed.digest != empty.digest
    assert changed.evidence_ids == ()

    first_evidence = EvidenceMetadata(
        evidence_id="evidence-1",
        captured_at=datetime.now(UTC),
        task_id="task-1",
        invocation_id="invocation-1",
        content_hash="1" * 64,
        artifact_location="fixture",
        kind="response_body",
        media_type="text/plain",
        encoding="utf-8",
        stored_bytes=4,
        truncated=False,
    )
    second_evidence = first_evidence.model_copy(update={"content_hash": "2" * 64})
    dependent = task(inputs={}).model_copy(
        update={
            "proposal": task().proposal.model_copy(
                update={"evidence_dependencies": ("evidence-1",)}
            )
        }
    )
    first_context = fingerprint_context(
        state.model_copy(update={"evidence_index": (first_evidence,)}),
        dependent,
        empty_session_context("session:test"),
    )
    second_context = fingerprint_context(
        state.model_copy(update={"evidence_index": (second_evidence,)}),
        dependent,
        empty_session_context("session:test"),
    )
    assert first_context.digest != second_context.digest
    assert first_context.evidence_ids == ("evidence-1",)
