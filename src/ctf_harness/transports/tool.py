"""Explicit live tool composition for registered, authorized test fixtures."""

from ctf_harness.contracts.tasks import HTTPRequest, ToolResult
from ctf_harness.ports import ToolCapturePort, ToolExecution
from ctf_harness.transports.browser import ScopedBrowserTransport
from ctf_harness.transports.http import ScopedHTTPTransport


class ScopedTool:
    def __init__(self, http: ScopedHTTPTransport, *, browser_action_limit: int = 10) -> None:
        self.http = http
        self.browser = ScopedBrowserTransport(http, action_limit=browser_action_limit)

    async def execute(self, execution: ToolExecution, *, capture: ToolCapturePort) -> ToolResult:
        adapter = self.http if isinstance(execution.specification, HTTPRequest) else self.browser
        return await adapter.execute(execution, capture=capture)

    def abort(self) -> None:
        self.browser.abort()

    async def close(self) -> None:
        await self.browser.close()
