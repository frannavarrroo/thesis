"""Invocation-local AR-06 capture collector; no target dispatch or regex engine."""

import hashlib
from collections.abc import Awaitable, Callable
from functools import partial
from typing import Never, TypeVar

from ctf_harness.contracts.evidence import (
    EvidenceReference,
    FlagMatch,
    PolicyDenial,
    RequestAttempt,
    RequestRecord,
)
from ctf_harness.contracts.labs import ActionTemplate
from ctf_harness.contracts.run import RunState
from ctf_harness.ports import EvidenceStore, EvidenceWrite, FlagMatcher, RequestLimitError
from ctf_harness.scope import PolicyViolation, safe_url, scoped_asset_url, scoped_url
from ctf_harness.supervisor import OperationExpired, SupervisionError, Supervisor
from ctf_harness.template_policy import authorize_request

T = TypeVar("T")


class CaptureError(ValueError):
    """Sanitized capture failure, latched even if an adapter catches it."""


def decoded(evidence: EvidenceWrite) -> str:
    return evidence.content.decode(evidence.metadata.encoding or "utf-8", errors="replace")


class CaptureCollector:
    def __init__(
        self,
        state: RunState,
        invocation_id: str,
        store: EvidenceStore | None,
        matcher: FlagMatcher | None,
        supervisor: Supervisor,
    ) -> None:
        self.template: ActionTemplate | None = None
        self.template_identity: tuple[str, str] | None = None
        self.target_origin = state.config.target_origin
        self.denials: list[PolicyDenial] = []
        self.task_id = state.active_task_id
        self.invocation_id = invocation_id
        self.store = store
        self.matcher = matcher
        self.supervisor = supervisor
        self.matching_incomplete = False
        self.deadline_exceeded = False
        self.request_limit = False
        self.requests: list[RequestRecord] = []
        self.evidence: list[EvidenceWrite] = []
        self.matches: list[FlagMatch] = []
        self.errors: list[str] = []
        self.evidence_storage_failed = False
        self.request_ids = {record.request_id for record in state.request_records}
        self.evidence_ids = {item.evidence_id for item in state.evidence_index}
        self.sealed = False

    def reject(self, code: str) -> Never:
        self.errors.append(code)
        raise CaptureError(code)

    def check_owner(self, task_id: str, invocation_id: str) -> None:
        if self.sealed:
            self.reject("capture_closed")
        if task_id != self.task_id or invocation_id != self.invocation_id:
            self.reject("capture_owner_mismatch")

    async def dispatch_request(
        self,
        request: RequestRecord | RequestAttempt,
        dispatch: Callable[[], Awaitable[T]],
        *,
        headers: dict[str, str] | None = None,
        body: bytes = b"",
    ) -> T:
        try:
            data = request.model_dump()
            source = str(data.pop("source", "http"))
            self.check_owner(request.task_id, request.invocation_id)
            try:
                external_asset = False
                try:
                    url = scoped_url(request.url, request.method, self.target_origin)
                except PolicyViolation as target_error:
                    if self.template is None:
                        raise target_error
                    try:
                        url = scoped_asset_url(
                            request.url,
                            request.method,
                            self.template.external_assets,
                            source,
                        )
                    except PolicyViolation:
                        raise target_error from None
                    external_asset = True
                if self.template_identity is not None and not external_asset:
                    if self.template is None or headers is None:
                        raise PolicyViolation("template_request_missing")
                    authorize_request(self.template, request.method, url, headers, body)
            except PolicyViolation as error:
                self.deny_request(RequestAttempt(**data, source=source), str(error))
                raise
            record = RequestRecord.model_validate(data | {"url": url})
        except (PolicyViolation, CaptureError):
            raise
        except (ValueError, AttributeError):
            self.reject("invalid_request_record")
        self.check_owner(record.task_id, record.invocation_id)
        if record.request_id in self.request_ids:
            self.reject("duplicate_request_id")
        self.supervisor.check_dispatch()
        if self.supervisor.requests >= self.supervisor.limits.target_requests_per_run:
            self.request_limit = True
            raise RequestLimitError()
        self.supervisor.requests += 1
        self.request_ids.add(record.request_id)
        self.requests.append(record)
        return await dispatch()

    def deny_request(self, attempt: RequestAttempt, reason: str) -> Never:
        self.check_owner(attempt.task_id, attempt.invocation_id)
        self.denials.append(
            PolicyDenial(
                task_id=attempt.task_id,
                invocation_id=attempt.invocation_id,
                method=attempt.method[:32],
                url=safe_url(attempt.url),
                source=attempt.source,
                reason=reason,
                template_id=self.template_identity[0] if self.template_identity else None,
                template_revision=self.template_identity[1] if self.template_identity else None,
            )
        )
        self.supervisor.abort()
        raise PolicyViolation(reason)

    def append_evidence(self, evidence: EvidenceWrite) -> None:
        try:
            item = EvidenceWrite.model_validate(evidence.model_dump())
        except (ValueError, AttributeError):
            self.reject("invalid_evidence")
            return
        metadata = item.metadata
        self.check_owner(metadata.task_id, metadata.invocation_id)
        if metadata.evidence_id in self.evidence_ids:
            self.reject("duplicate_evidence_id")
        if len(item.content) != metadata.stored_bytes:
            self.reject("evidence_length_mismatch")
        if hashlib.sha256(item.content).hexdigest() != metadata.content_hash:
            self.reject("evidence_hash_mismatch")
        if self.store is None or self.matcher is None:
            self.reject("capture_not_configured")
        assert self.store is not None
        try:
            self.store.append(item.model_copy(deep=True))
        except Exception:
            self.evidence_storage_failed = True
            self.reject("evidence_store_failed")
        self.evidence_ids.add(metadata.evidence_id)
        self.evidence.append(item)

    async def settle(self, state: RunState) -> None:
        """Seal callbacks and match accepted captures, retaining earlier valid matches."""
        self.sealed = True
        if not self.evidence:
            return
        assert self.store is not None and self.matcher is not None
        textual = state.config.deployment.capture.textual_media_types
        for item in self.evidence:
            if self.supervisor.expired or self.supervisor.grace_deadline is not None:
                self.matching_incomplete = True
                self.deadline_exceeded = self.supervisor.expired
                break
            metadata = item.metadata
            media_type = metadata.media_type.partition(";")[0].strip().lower()
            if metadata.kind != "dom_text" and not (
                metadata.kind == "response_body" and media_type in textual
            ):
                continue
            try:
                stored = self.store.read(EvidenceReference(evidence_id=metadata.evidence_id))
                if stored != item.content:
                    raise ValueError("stored evidence differs")
                text = decoded(item)
                matches: tuple[FlagMatch, ...] = await self.supervisor.invoke(
                    partial(
                        self.matcher.match,
                        item.model_copy(deep=True),
                        pattern=state.config.inputs.flag_regex,
                        timeout_seconds=state.config.deployment.limits.regex_seconds,
                    ),
                    state.config.deployment.limits.regex_seconds,
                    "regex_timeout",
                )
                found = False
                for raw in sorted(matches, key=lambda match: match.start):
                    match = FlagMatch.model_validate(raw.model_dump())
                    if match.end <= match.start:
                        continue
                    if (
                        match.evidence_id != metadata.evidence_id
                        or match.end > len(text)
                        or text[match.start : match.end] != match.text
                    ):
                        raise ValueError("ungrounded match")
                    self.matches.append(match)
                    found = True
                    break
                if found:
                    break
            except SupervisionError:
                raise
            except OperationExpired as error:
                self.matching_incomplete = True
                if error.code == "run_deadline":
                    self.deadline_exceeded = True
                else:
                    self.errors.append(error.code)
                break
            except TimeoutError:
                self.errors.append("regex_timeout")
                break
            except Exception:
                self.errors.append("flag_matcher_failed")
                break
