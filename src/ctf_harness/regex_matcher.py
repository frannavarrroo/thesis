"""Bounded Python `re` matcher using one isolated worker per evidence operation."""

import asyncio
import json
import platform
import sys
from pathlib import Path

from ctf_harness.contracts.evidence import FlagMatch
from ctf_harness.contracts.regex import RegexMetadata
from ctf_harness.ports import EvidenceWrite


class RegexTimeoutError(TimeoutError):
    """The isolated matcher exceeded its configured operation deadline."""


class PythonRegexFlagMatcher:
    engine = "python-re"

    def __init__(self) -> None:
        self.metadata = RegexMetadata(
            engine=self.engine,
            version=platform.python_version(),
            flags=(),
        )
        self._processes: set[asyncio.subprocess.Process] = set()
        self._closed = False

    @staticmethod
    def worker_command() -> list[str]:
        worker = Path(__file__).with_name("_flag_matcher_worker.py")
        return [sys.executable, "-I", "-S", str(worker)]

    def abort(self) -> None:
        self._closed = True
        for process in tuple(self._processes):
            if process.returncode is None:
                try:
                    process.kill()
                except ProcessLookupError:
                    pass

    async def match(
        self,
        evidence: EvidenceWrite,
        *,
        pattern: str,
        timeout_seconds: float,
    ) -> tuple[FlagMatch, ...]:
        if self._closed:
            raise RuntimeError("matcher_closed")
        text = evidence.content.decode(
            evidence.metadata.encoding or "utf-8",
            errors="replace",
        )
        payload = json.dumps(
            {"pattern": pattern, "text": text},
            ensure_ascii=True,
        ).encode("ascii")
        process: asyncio.subprocess.Process | None = None
        try:
            async with asyncio.timeout(timeout_seconds):
                process = await asyncio.create_subprocess_exec(
                    *self.worker_command(),
                    stdin=asyncio.subprocess.PIPE,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.DEVNULL,
                )
                self._processes.add(process)
                if self._closed:
                    process.kill()
                stdout, _ = await process.communicate(payload)
                if self._closed:
                    raise RuntimeError("matcher_closed")
                if process.returncode != 0:
                    raise RuntimeError("regex_worker_failed")
                try:
                    response = json.loads(stdout)
                except (UnicodeDecodeError, json.JSONDecodeError):
                    raise RuntimeError("regex_worker_failed") from None
                if not isinstance(response, dict) or "match" not in response:
                    raise RuntimeError("regex_worker_failed")
                raw = response["match"]
                if raw is None:
                    return ()
                match = FlagMatch(
                    evidence_id=evidence.metadata.evidence_id,
                    start=raw["start"],
                    end=raw["end"],
                    text=raw["text"],
                )
                if match.end <= match.start or text[match.start : match.end] != match.text:
                    raise RuntimeError("regex_worker_failed")
                return (match,)
        except TimeoutError:
            raise RegexTimeoutError("regex_timeout") from None
        except asyncio.CancelledError:
            raise
        finally:
            if process is not None:
                if process.returncode is None:
                    try:
                        process.kill()
                    except ProcessLookupError:
                        pass
                await process.wait()
                self._processes.discard(process)
