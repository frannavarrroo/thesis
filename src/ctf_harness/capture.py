"""Invocation-local AR-06 capture collector; no target dispatch or regex engine."""

import hashlib

from ctf_harness.contracts.evidence import EvidenceReference, FlagMatch, RequestRecord
from ctf_harness.contracts.run import RunState
from ctf_harness.ports import EvidenceStore, EvidenceWrite, FlagMatcher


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
    ) -> None:
        self.task_id = state.active_task_id
        self.invocation_id = invocation_id
        self.store = store
        self.matcher = matcher
        self.requests: list[RequestRecord] = []
        self.evidence: list[EvidenceWrite] = []
        self.matches: list[FlagMatch] = []
        self.errors: list[str] = []
        self.request_ids = {record.request_id for record in state.request_records}
        self.evidence_ids = {item.evidence_id for item in state.evidence_index}
        self.sealed = False

    def reject(self, code: str) -> None:
        self.errors.append(code)
        raise CaptureError(code)

    def check_owner(self, task_id: str, invocation_id: str) -> None:
        if self.sealed:
            self.reject("capture_closed")
        if task_id != self.task_id or invocation_id != self.invocation_id:
            self.reject("capture_owner_mismatch")

    def record_request(self, request: RequestRecord) -> None:
        try:
            record = RequestRecord.model_validate(request.model_dump())
        except (ValueError, AttributeError):
            self.reject("invalid_request_record")
            return
        self.check_owner(record.task_id, record.invocation_id)
        if record.request_id in self.request_ids:
            self.reject("duplicate_request_id")
        self.request_ids.add(record.request_id)
        self.requests.append(record)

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
            self.reject("evidence_store_failed")
        self.evidence_ids.add(metadata.evidence_id)
        self.evidence.append(item)

    def settle(self, state: RunState) -> None:
        """Seal callbacks and match accepted captures, retaining earlier valid matches."""
        self.sealed = True
        if not self.evidence:
            return
        assert self.store is not None and self.matcher is not None
        textual = state.config.deployment.capture.textual_media_types
        for item in self.evidence:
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
                matches = self.matcher.match(
                    item.model_copy(deep=True),
                    pattern=state.config.inputs.flag_regex,
                    timeout_seconds=state.config.deployment.limits.regex_seconds,
                )
                for raw in sorted(matches, key=lambda match: match.start):
                    match = FlagMatch.model_validate(raw.model_dump())
                    if (
                        match.evidence_id != metadata.evidence_id
                        or match.end <= match.start
                        or match.end > len(text)
                        or text[match.start : match.end] != match.text
                    ):
                        raise ValueError("ungrounded match")
                    self.matches.append(match)
            except TimeoutError:
                self.errors.append("regex_timeout")
            except Exception:
                self.errors.append("flag_matcher_failed")
