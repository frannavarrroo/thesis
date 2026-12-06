"""Vocabulary shared by persisted state and restricted node outputs."""

from enum import StrEnum


class Phase(StrEnum):
    RECONNAISSANCE = "reconnaissance"
    VULNERABILITY_ANALYSIS = "vulnerability_analysis"
    EXPLOITATION = "exploitation"


class Worker(StrEnum):
    HTTP = "HTTPWorker"
    BROWSER = "BrowserWorker"


class BrowserAssetSource(StrEnum):
    STYLESHEET = "stylesheet"
    IMAGE = "image"
    FONT = "font"


class VulnerabilityClass(StrEnum):
    RECONNAISSANCE = "reconnaissance"
    SQLI = "sqli"
    SSRF = "ssrf"
    COMPONENT = "known_vulnerable_component"


class TaskStatus(StrEnum):
    PLANNED = "planned"
    PREPARED = "prepared"
    EXECUTING = "executing"
    COMPLETED = "completed"
    FAILED = "failed"
    REJECTED = "rejected"
    INTERRUPTED = "interrupted"


class Assessment(StrEnum):
    POSITIVE = "positive"
    NEGATIVE = "negative"
    INCONCLUSIVE = "inconclusive"


class EvidenceBasis(StrEnum):
    RESULT_DATA = "result_data"
    STATE_CHANGE = "state_change"
    ERROR = "error"
    METADATA = "metadata"
    REFLECTION_ONLY = "reflection_only"
    NO_CHANGE = "no_change"


class FindingStatus(StrEnum):
    SUSPECTED = "suspected"
    CONFIRMED = "confirmed"
    REFUTED = "refuted"


class HypothesisStatus(StrEnum):
    OPEN = "open"
    SUPPORTED = "supported"
    REFUTED = "refuted"


class RunStatus(StrEnum):
    RUNNING = "running"
    REPORTING = "reporting"
    FINISHED = "finished"


class TerminationReason(StrEnum):
    FLAG_FOUND = "flag_found"
    POLICY_VIOLATION = "policy_violation"
    FATAL_ERROR = "fatal_error"
    INVALID_OUTPUT = "invalid_output"
    DEADLINE_EXCEEDED = "deadline_exceeded"
    REQUEST_LIMIT = "request_limit"
    ITERATION_LIMIT = "iteration_limit"
    TASK_EXHAUSTED = "task_exhausted"
