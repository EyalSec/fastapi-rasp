"""A deliberately unsafe FastAPI app: each endpoint hands request data to a risky operation."""

import asyncio
import base64
import os
import pickle
import subprocess
import sys

from fastapi import FastAPI, Request
from fastapi.responses import PlainTextResponse

from fastapi_rasp import GuardBlocked, RASPMiddleware, current_request


def create_app(**options):
    app = FastAPI()

    @app.get("/ping", response_class=PlainTextResponse)
    def ping(host: str = "127.0.0.1"):           # sync: runs in the thread pool
        return f"rc={os.system('true ' + host)}"

    @app.get("/run", response_class=PlainTextResponse)
    def run(arg: str = "x"):
        out = subprocess.run([sys.executable, "-c", "print(1)", arg], capture_output=True)
        return out.stdout.decode()

    @app.get("/calc", response_class=PlainTextResponse)
    async def calc(expr: str = "1+1"):           # async: runs on the event loop
        await asyncio.sleep(0)
        return str(eval(expr))

    @app.post("/load", response_class=PlainTextResponse)
    async def load(request: Request):
        return repr(pickle.loads(base64.b64decode(await request.body())))

    @app.get("/caught", response_class=PlainTextResponse)
    def caught():
        try:
            os.system("true")
        except GuardBlocked:
            return "handled"
        return "ran"

    @app.get("/whoami")
    async def whoami():
        ctx = current_request()
        return {"request_id": ctx.request_id if ctx else None}

    app.add_middleware(RASPMiddleware, **options)
    return app
