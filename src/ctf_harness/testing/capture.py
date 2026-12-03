"""Offline evidence storage and trusted scripted flag-matching double."""

from collections.abc import Mapping

from ctf_harness.capture import decoded
from ctf_harness.contracts.evidence import EvidenceReference, FlagMatch
from ctf_harness.contracts.regex import RegexMetadata
from ctf_harness.ports import EvidenceWrite


class InMemoryEvidenceStore:
    def __init__(self) -> None:
        self._items: dict[str, EvidenceWrite] = {}

    def append(self, evidence: EvidenceWrite) -> None:
        item = EvidenceWrite.model_validate(evidence.model_dump())
        key = item.metadata.evidence_id
        if key in self._items:
            raise ValueError("duplicate evidence ID")
        self._items[key] = item

    def read(self, reference: EvidenceReference) -> bytes:
        item = self._items[reference.evidence_id]
        if reference.start is None and reference.end is None:
            return item.content
        if reference.start is None or reference.end is None:
            raise ValueError("both offsets required")
        value = item.content if reference.offset_unit == "byte" else decoded(item)
        if reference.end < reference.start or reference.end > len(value):
            raise ValueError("invalid evidence offsets")
        part = value[reference.start : reference.end]
        return part if isinstance(part, bytes) else part.encode("utf-8")


class ScriptedFlagMatcher:
    """Returns supplied matches; never executes the configured regex."""

    def __init__(
        self,
        responses: Mapping[str, tuple[FlagMatch, ...] | Exception] | None = None,
        *,
        metadata: RegexMetadata | None = None,
    ) -> None:
        self.responses = dict(responses or {})
        self.calls: list[tuple[EvidenceWrite, str, float]] = []
        self.metadata = metadata or RegexMetadata(
            engine="scripted",
            version="fixture",
        )

    def abort(self) -> None:
        pass

    async def match(
        self, evidence: EvidenceWrite, *, pattern: str, timeout_seconds: float
    ) -> tuple[FlagMatch, ...]:
        self.calls.append((evidence.model_copy(deep=True), pattern, timeout_seconds))
        response = self.responses.get(evidence.metadata.evidence_id, ())
        if isinstance(response, Exception):
            raise response
        return tuple(match.model_copy(deep=True) for match in response)
