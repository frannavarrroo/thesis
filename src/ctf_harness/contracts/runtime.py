"""Runtime package and interpreter versions pinned for a run."""

from ctf_harness.contracts.base import Identifier, Record


class RuntimeVersions(Record):
    harness: Identifier
    python: Identifier
    langchain: Identifier
    langchain_openai: Identifier
    langgraph: Identifier
    openai: Identifier
    playwright: Identifier
