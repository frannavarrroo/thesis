"""AR-07 supervision for nonblocking, abortable async adapters."""

import asyncio
from collections.abc import Awaitable, Callable
from typing import TypeVar

from ctf_harness.config import Limits
from ctf_harness.contracts.enums import TerminationReason
from ctf_harness.ports import FlagMatcher, RunDeadlineError, ToolPort

T = TypeVar("T")


class SupervisionError(RuntimeError):
    """An adapter violated the abort/settlement contract; no completion is claimed."""


class OperationExpired(Exception):
    def __init__(self, code: str, reason: TerminationReason) -> None:
        super().__init__(code)
        self.code = code
        self.reason = reason


class Supervisor:
    def __init__(self, limits: Limits, tool: ToolPort, matcher: FlagMatcher | None) -> None:
        self.limits = limits
        self.tool = tool
        self.matcher = matcher
        self.loop = asyncio.get_running_loop()
        self.deadline = self.loop.time() + limits.run_seconds
        self.grace_deadline: float | None = None
        self.gate_open = True
        self.aborted = False
        self.closed = False
        self.requests = 0

    @property
    def expired(self) -> bool:
        return self.loop.time() >= self.deadline

    def check_dispatch(self) -> None:
        if self.expired:
            self.abort()
            raise RunDeadlineError()
        if not self.gate_open:
            raise RunDeadlineError()

    def abort(self) -> None:
        self.gate_open = False
        if self.grace_deadline is None:
            self.grace_deadline = self.loop.time() + self.limits.cancellation_grace_seconds
        if self.aborted:
            return
        self.aborted = True
        try:
            self.tool.abort()
            if self.matcher is not None:
                self.matcher.abort()
        except Exception:
            raise SupervisionError("adapter_abort_failed") from None

    def remaining_grace(self) -> float:
        assert self.grace_deadline is not None
        return max(0.0, self.grace_deadline - self.loop.time())

    @staticmethod
    def retrieve(task: asyncio.Task[T]) -> None:
        if not task.cancelled():
            task.exception()

    async def cancel(self, task: asyncio.Task[T]) -> None:
        task.cancel()
        # Reserve half of the shared remainder for cleanup and entry into reporting.
        done, _ = await asyncio.wait({task}, timeout=self.remaining_grace() / 2)
        if task not in done:
            task.add_done_callback(self.retrieve)
            raise SupervisionError("adapter_did_not_settle")
        if not task.cancelled():
            task.exception()

    async def invoke(self, call: Callable[[], Awaitable[T]], seconds: float, code: str) -> T:
        if self.expired:
            self.abort()
            raise OperationExpired("run_deadline", TerminationReason.DEADLINE_EXCEEDED)
        if self.grace_deadline is not None:
            # No new adapter work is admitted after shutdown starts.
            raise OperationExpired(code, TerminationReason.FATAL_ERROR)
        operation_deadline = self.loop.time() + seconds
        effective = min(operation_deadline, self.deadline)

        async def invoke() -> T:
            return await call()

        task = asyncio.create_task(invoke())
        try:
            done, _ = await asyncio.wait({task}, timeout=max(0.0, effective - self.loop.time()))
            if task in done and self.loop.time() < effective:
                return task.result()
            run_expired = self.deadline <= operation_deadline and self.expired
            try:
                self.abort()
            finally:
                await self.cancel(task)
            raise OperationExpired(
                "run_deadline" if run_expired else code,
                TerminationReason.DEADLINE_EXCEEDED
                if run_expired
                else TerminationReason.FATAL_ERROR,
            )
        except asyncio.CancelledError:
            try:
                self.abort()
            finally:
                await self.cancel(task)
            raise

    async def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        self.abort()
        task = asyncio.create_task(self.tool.close())
        try:
            done, _ = await asyncio.wait({task}, timeout=self.remaining_grace() / 2)
        except asyncio.CancelledError:
            await self.cancel(task)
            raise
        if task in done:
            try:
                task.result()
            except Exception:
                raise SupervisionError("cleanup_failed") from None
            return
        # A stalled async close cannot hold reporting hostage once transport is aborted.
        await self.cancel(task)
