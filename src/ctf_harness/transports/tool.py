"""Explicit live tool composition for registered, authorized test fixtures."""

from ctf_harness.contracts.session import SessionContextSnapshot
from ctf_harness.contracts.tasks import BrowserAction, HTTPRequest, ToolResult
from ctf_harness.ports import ToolCapturePort, ToolExecution
from ctf_harness.transports.browser import ScopedBrowserTransport
from ctf_harness.transports.http import ScopedHTTPTransport


class ScopedTool:
    requires_template_authorization = True

    def __init__(self, http: ScopedHTTPTransport, *, browser_action_limit: int = 10) -> None:
        self.http = http
        self.browser = ScopedBrowserTransport(http, action_limit=browser_action_limit)

    def session_context(self, session_context_id: str) -> SessionContextSnapshot:
        self.http.bind_session(session_context_id)
        if self.http.cookies is None:
            raise RuntimeError("session_not_bound")
        return self.http.cookies.snapshot()

    async def execute(self, execution: ToolExecution, *, capture: ToolCapturePort) -> ToolResult:
        self.http.bind_session(execution.session_context_id)
        spec = execution.specification
        if isinstance(spec, HTTPRequest):
            adapter: ScopedHTTPTransport | ScopedBrowserTransport = self.http
            HTTPRequest.model_validate(spec.model_dump())
        elif isinstance(spec, BrowserAction):
            adapter = self.browser
            BrowserAction.model_validate(spec.model_dump())
        else:
            raise ValueError("unsupported tool operation")
        return await adapter.execute(execution, capture=capture)

    def abort(self) -> None:
        self.browser.abort()

    async def close(self) -> None:
        await self.browser.close()
