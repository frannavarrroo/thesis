"""FL-01 isolated Python regex matcher behavior."""

import asyncio
import hashlib
import sys
from datetime import UTC, datetime

import pytest

from ctf_harness.contracts.evidence import EvidenceMetadata
from ctf_harness.ports import EvidenceWrite
from ctf_harness.regex_matcher import PythonRegexFlagMatcher, RegexTimeoutError


def evidence(text: str, *, evidence_id: str = "e-1") -> EvidenceWrite:
    content = text.encode("utf-8")
    return EvidenceWrite(
        metadata=EvidenceMetadata(
            evidence_id=evidence_id,
            captured_at=datetime.now(UTC),
            task_id="task-1",
            invocation_id="invocation-1",
            content_hash=hashlib.sha256(content).hexdigest(),
            artifact_location="fixture",
            kind="response_body",
            media_type="text/plain; charset=utf-8",
            encoding="utf-8",
            stored_bytes=len(content),
            truncated=False,
        ),
        content=content,
    )


def test_real_matcher_returns_first_nonempty_character_match() -> None:
    matcher = PythonRegexFlagMatcher()
    matches = asyncio.run(
        matcher.match(
            evidence("é first FLAG then FLAG"),
            pattern="FLAG",
            timeout_seconds=1.0,
        )
    )
    assert matcher.metadata.engine == "python-re"
    assert matcher.metadata.flags == ()
    assert len(matches) == 1
    assert (matches[0].start, matches[0].end, matches[0].text) == (8, 12, "FLAG")


def test_zero_length_lookahead_does_not_count() -> None:
    matcher = PythonRegexFlagMatcher()
    matches = asyncio.run(
        matcher.match(
            evidence("FLAG"),
            pattern="(?=FLAG)",
            timeout_seconds=1.0,
        )
    )
    assert matches == ()


def test_timeout_kills_worker(monkeypatch: pytest.MonkeyPatch) -> None:
    matcher = PythonRegexFlagMatcher()
    monkeypatch.setattr(
        matcher,
        "worker_command",
        lambda: [sys.executable, "-c", "import time; time.sleep(30)"],
    )
    with pytest.raises(RegexTimeoutError):
        asyncio.run(
            matcher.match(
                evidence("FLAG"),
                pattern="FLAG",
                timeout_seconds=0.05,
            )
        )
    assert not matcher._processes


def test_abort_terminates_active_worker(monkeypatch: pytest.MonkeyPatch) -> None:
    matcher = PythonRegexFlagMatcher()
    monkeypatch.setattr(
        matcher,
        "worker_command",
        lambda: [sys.executable, "-c", "import time; time.sleep(30)"],
    )

    async def exercise() -> None:
        operation = asyncio.create_task(
            matcher.match(
                evidence("FLAG"),
                pattern="FLAG",
                timeout_seconds=5.0,
            )
        )
        while not matcher._processes:
            await asyncio.sleep(0.01)
        matcher.abort()
        with pytest.raises(RuntimeError, match="matcher_closed"):
            await operation
        assert not matcher._processes

    asyncio.run(exercise())


def test_malformed_worker_output_is_sanitized(monkeypatch: pytest.MonkeyPatch) -> None:
    matcher = PythonRegexFlagMatcher()
    monkeypatch.setattr(
        matcher,
        "worker_command",
        lambda: [sys.executable, "-c", "print('PRIVATE')"],
    )
    with pytest.raises(RuntimeError, match="regex_worker_failed"):
        asyncio.run(
            matcher.match(
                evidence("FLAG"),
                pattern="FLAG",
                timeout_seconds=1.0,
            )
        )
