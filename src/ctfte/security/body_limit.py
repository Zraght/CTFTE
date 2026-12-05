"""Pure-ASGI request body size limit that does not rely on Content-Length.

``Content-Length`` is only a hint (absent with chunked transfer encoding, and a client can lie), so the
bytes actually delivered to the application are counted and the request is aborted with 413 as soon as
the limit is crossed, before the whole body is buffered by the framework.
"""
from __future__ import annotations

import json
from collections.abc import Awaitable, Callable, MutableMapping
from typing import Any

Scope = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[MutableMapping[str, Any]]]
Send = Callable[[MutableMapping[str, Any]], Awaitable[None]]


class BodySizeLimitMiddleware:
    def __init__(self, app: Callable[..., Awaitable[None]], max_bytes: int) -> None:
        self.app, self.max_bytes = app, max_bytes

    async def _reject(self, scope: Scope, send: Send) -> None:
        rid = scope.get("state", {}).get("request_id", "-")
        body = json.dumps({"error": {"code": "payload_too_large", "message": f"body exceeds {self.max_bytes} bytes", "request_id": rid}}).encode()
        await send({"type": "http.response.start", "status": 413,
                    "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode()), (b"connection", b"close")]})
        await send({"type": "http.response.body", "body": body})

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        declared = dict(scope["headers"]).get(b"content-length")
        if declared is not None:
            try:
                if int(declared) > self.max_bytes:
                    await self._reject(scope, send)
                    return
            except ValueError:
                await self._reject(scope, send)  # malformed length: refuse instead of guessing
                return
        seen = 0
        exceeded = False
        replaced = False

        async def counting_receive() -> MutableMapping[str, Any]:
            nonlocal seen, exceeded
            if exceeded:  # stop feeding the application: it sees an empty, terminated body
                return {"type": "http.request", "body": b"", "more_body": False}
            msg = await receive()
            if msg["type"] == "http.request":
                seen += len(msg.get("body", b""))
                if seen > self.max_bytes:
                    exceeded = True
                    return {"type": "http.request", "body": b"", "more_body": False}
            return msg

        async def guarded_send(msg: MutableMapping[str, Any]) -> None:
            # Frameworks (FastAPI) convert exceptions raised while reading the body into 400/422 responses, so an
            # exception is not a reliable signal: once the limit was crossed, whatever the app answers is replaced by 413.
            nonlocal replaced
            if exceeded:
                if not replaced:
                    replaced = True
                    await self._reject(scope, send)
                return
            await send(msg)

        await self.app(scope, counting_receive, guarded_send)
        if exceeded and not replaced:
            await self._reject(scope, send)
