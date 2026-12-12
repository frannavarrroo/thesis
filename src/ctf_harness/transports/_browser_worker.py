"""Persistent Playwright worker. All target HTTP traffic is fulfilled by the parent."""

import asyncio
import base64
import json
import sys
from collections.abc import Sequence
from typing import TYPE_CHECKING, Any, cast
from urllib.parse import urlsplit

from playwright.async_api import (
    Dialog,
    Page,
    Route,
    WebSocketRoute,
    async_playwright,
)

if TYPE_CHECKING:
    from playwright._impl._api_structures import SetCookieParam


def emit(message: dict[str, Any]) -> None:
    print(json.dumps(message), flush=True)


async def run(config: dict[str, Any]) -> None:
    sequence = 0
    pending: dict[int, asyncio.Future[dict[str, Any]]] = {}
    commands: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue()
    page_tasks: set[asyncio.Task[None]] = set()
    cookie_lock = asyncio.Lock()

    async def receive() -> None:
        while line := await asyncio.to_thread(sys.stdin.buffer.readline):
            message = json.loads(line)
            if message.get("kind") == "response":
                future = pending.get(message.get("id"))
                if future is not None and not future.done():
                    future.set_result(message)
            elif message.get("kind") in {"execute", "shutdown"}:
                await commands.put(message)
        await commands.put(None)

    receiver = asyncio.create_task(receive())

    async def rpc(message: dict[str, Any]) -> dict[str, Any]:
        nonlocal sequence
        sequence += 1
        key = sequence
        future: asyncio.Future[dict[str, Any]] = asyncio.get_running_loop().create_future()
        pending[key] = future
        emit({**message, "id": key})
        try:
            return await future
        finally:
            pending.pop(key, None)

    async def deny(url: str, source: str, reason: str, method: str = "GET") -> None:
        await rpc(
            {"kind": "denial", "url": url, "method": method, "source": source, "reason": reason}
        )

    async def replace_cookies(cookies: list[dict[str, Any]]) -> None:
        async with cookie_lock:
            await context.clear_cookies()
            if cookies:
                await context.add_cookies(cast("Sequence[SetCookieParam]", cookies))

    async with async_playwright() as playwright:
        browser = await playwright.chromium.launch(
            headless=True,
            args=[
                "--disable-background-networking",
                "--disable-component-update",
                "--disable-domain-reliability",
                "--disable-features=MediaRouter,OptimizationHints",
                "--disable-quic",
                "--no-proxy-server",
            ],
        )
        context = await browser.new_context(service_workers="block", accept_downloads=False)
        context.set_default_timeout(config.get("timeout_ms", 30000))

        async def feature(source: Any, payload: dict[str, Any]) -> None:
            await deny(str(payload.get("url", "")), str(payload["source"]), str(payload["reason"]))

        await context.expose_binding("__harness_denial", feature)
        await context.add_init_script("""
(() => {
 const deny = (url, source, reason) => window.__harness_denial({url:String(url),source,reason});
 const allowed = url => {
   try { return ['http:','https:'].includes(new URL(url,location.href).protocol); }
   catch { return false; }
 };
 if (navigator.serviceWorker) navigator.serviceWorker.register = url => {
   deny(url,'service_worker','service_worker_disabled');
   return Promise.reject(new Error('disabled'));
 };
 const originalOpen = window.open;
 window.open = function(url, ...args) {
   if (url && !allowed(url)) { deny(url,'popup','scheme_not_allowed'); return null; }
   return originalOpen.call(this,url,...args);
 };
 document.addEventListener('click', event => {
   const link = event.target.closest?.('a');
   if (link && (link.hasAttribute('download') || !allowed(link.href))) {
     event.preventDefault();
     deny(link.href,'navigation',link.hasAttribute('download')
       ? 'download_disabled' : 'scheme_not_allowed');
   }
 },true);
})();
""")

        async def route(handler: Route) -> None:
            req = handler.request
            if urlsplit(req.url).scheme not in {"http", "https"}:
                await deny(req.url, req.resource_type, "scheme_not_allowed", req.method)
                await handler.abort()
                return
            body = req.post_data_buffer or b""
            if len(body) > config["limit"]:
                await deny(req.url, req.resource_type, "request_body_limit", req.method)
                await handler.abort()
                return
            message = await rpc(
                {
                    "kind": "request",
                    "url": req.url,
                    "method": req.method,
                    "headers": await req.all_headers(),
                    "body": base64.b64encode(body).decode(),
                    "source": req.resource_type,
                }
            )
            if message.get("error"):
                await handler.abort()
                return
            headers = message["headers"]
            if (
                req.resource_type != "font"
                and headers.get("content-disposition", "").partition(";")[0].strip().lower()
                == "attachment"
            ):
                await deny(req.url, "download", "download_disabled", req.method)
                await handler.abort()
                return
            await replace_cookies(message.get("cookies", []))
            await handler.fulfill(
                status=message["status"],
                headers=headers,
                body=base64.b64decode(message["body"]),
            )

        async def websocket(socket: WebSocketRoute) -> None:
            await deny(socket.url, "websocket", "websocket_disabled")
            await socket.close()

        await context.route("**/*", route)
        await context.route_web_socket("**/*", websocket)

        async def observe_page(page: Page) -> None:
            async def download(download: Any) -> None:
                await download.cancel()
                await deny(download.url, "download", "download_disabled")

            async def dialog(item: Dialog) -> None:
                await item.dismiss()

            page.on("download", download)
            page.on("dialog", dialog)

        def on_page(page: Page) -> None:
            task = asyncio.create_task(observe_page(page))
            page_tasks.add(task)
            task.add_done_callback(page_tasks.discard)

        context.on("page", on_page)
        emit({"kind": "ready"})

        try:
            while True:
                command = await commands.get()
                if command is None or command["kind"] == "shutdown":
                    break
                try:
                    async with asyncio.timeout(command["timeout_ms"] / 1000):
                        await replace_cookies(command.get("cookies", []))
                        page = await context.new_page()
                        try:
                            for step in command["steps"]:
                                operation = step["operation"]
                                if operation == "navigate":
                                    url = step.get("value") or config["origin"]
                                    if urlsplit(url).scheme not in {"http", "https"}:
                                        await deny(url, "navigation", "scheme_not_allowed")
                                        break
                                    await page.goto(url, wait_until="load")
                                elif operation == "fill":
                                    await page.locator(step["selector"]).fill(
                                        step.get("value") or ""
                                    )
                                elif operation == "click":
                                    await page.locator(step["selector"]).click()
                                elif operation == "capture_text":
                                    text = await page.locator("body").inner_text()
                                    emit(
                                        {
                                            "kind": "dom",
                                            "id": command["id"],
                                            "text": text[: config["limit"]],
                                        }
                                    )
                            for current in context.pages:
                                await current.wait_for_load_state("networkidle")
                            cookies = await context.cookies()
                        finally:
                            for current in context.pages:
                                await current.close()
                        emit(
                            {
                                "kind": "cookies",
                                "id": command["id"],
                                "cookies": cookies,
                            }
                        )
                        emit({"kind": "done", "id": command["id"]})
                except Exception:
                    emit({"kind": "error", "id": command["id"]})
        finally:
            if page_tasks:
                await asyncio.gather(*page_tasks, return_exceptions=True)
            await context.close()
            await browser.close()
            receiver.cancel()


def main() -> None:
    print("sc02-worker-ready", flush=True)
    config = json.loads(sys.stdin.buffer.readline())
    try:
        asyncio.run(run(config))
    except Exception:
        emit({"kind": "error", "code": "browser_execution_failed"})
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
