"""Trusted regex-engine metadata recorded independently of evidence content."""

from ctf_harness.contracts.base import Identifier, Record


class RegexMetadata(Record):
    engine: Identifier
    version: Identifier
    flags: tuple[Identifier, ...] = ()
