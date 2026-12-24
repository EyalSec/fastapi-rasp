"""fastapi-rasp: RASP for FastAPI and Starlette, by EyalSec.

    from fastapi import FastAPI
    from fastapi_rasp import RASPMiddleware

    app = FastAPI()
    app.add_middleware(RASPMiddleware)                 # report
    # app.add_middleware(RASPMiddleware, mode="block") # block

Every shell command, ``eval``/``exec`` of a string, pickle load and outbound
connection a request makes is reported with the request that caused it, for
async endpoints and for sync endpoints run in the thread pool alike.
"""

from __future__ import annotations

import json
from typing import Any, Optional

from ._core import (CATEGORIES, DEFAULT_BLOCK, GuardBlocked, RASPEngine, RequestContext,
                    Settings, current_request)

__version__ = "0.1.2"
__all__ = ["RASPMiddleware", "CATEGORIES", "DEFAULT_BLOCK", "GuardBlocked",
           "RequestContext", "Settings", "current_request", "__version__"]


class RASPMiddleware:
    """Pure ASGI middleware: runtime application self-protection.

    Options may be passed as keyword arguments (``mode="block"``) or set in the
    environment (``RASP_MODE``): ``mode``, ``block``, ``report``,
    ``allow_commands``, ``allow_hosts``, ``block_status``,
    ``request_id_header``, ``log_file``, ``on_request``, ``on_record``,
    ``block_outside_requests``, ``include_libraries``.

    The request is held in a context variable, which asyncio tasks and
    Starlette's thread pool both copy, so records from sync and async
    endpoints are tagged with the right request even under concurrency.
    """

    def __init__(self, app, **options: Any):
        self.app = app
        self.engine = RASPEngine(Settings.resolve(options))
        self.engine.install()

    @property
    def settings(self) -> Settings:
        return self.engine.settings

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or self.settings.mode == "off":
            await self.app(scope, receive, send)
            return
        rid = None
        want = (self.settings.request_id_header or "").lower().encode("latin-1")
        accept = b""
        for k, v in scope.get("headers") or ():
            if want and k == want:
                rid = v.decode("latin-1")
            elif k == b"accept":
                accept = v
        client = scope.get("client")
        ctx, token = self.engine.begin(scope.get("method", ""), scope.get("path", ""),
                                       client[0] if client else None, rid)
        scope.setdefault("state", {})["rasp"] = ctx
        started = False

        async def send_wrapper(message):
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
                ctx.status = message["status"]
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        except GuardBlocked:
            if started:
                raise
            await self._send_blocked(ctx, send, accept)
        except BaseException:
            if ctx.status is None:
                ctx.status = 500
            raise
        finally:
            self.engine.end(ctx, token)

    async def _send_blocked(self, ctx: RequestContext, send, accept: bytes) -> None:
        status = self.settings.block_status
        ctx.status = status
        detail = "Blocked by runtime protection."
        if b"text/plain" in accept and b"json" not in accept:
            body = f"{detail} Request ID: {ctx.request_id}\n".encode()
            ctype = b"text/plain; charset=utf-8"
        else:
            body = json.dumps({"detail": detail, "request_id": ctx.request_id}).encode()
            ctype = b"application/json"
        await send({"type": "http.response.start", "status": status,
                    "headers": [(b"content-type", ctype),
                                (b"content-length", str(len(body)).encode())]})
        await send({"type": "http.response.body", "body": body})
