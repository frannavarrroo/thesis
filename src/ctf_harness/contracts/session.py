"""Opaque runtime session context state; cookie values are intentionally absent."""

from ctf_harness.contracts.base import Counter, Identifier, Record, Sha256


class SessionContextSnapshot(Record):
    session_context_id: Identifier
    version: Counter
    digest: Sha256
