"""The HTTP surface: a minimal ASGI app over uvicorn.

All API routing, checking and answering lives in ``core.State.dispatch``.  This
layer speaks HTTP and also serves the dashboard's offline files directly from
the image; it never proxies or loads anything from another host.
"""
from __future__ import annotations

import json
import mimetypes
import os
from pathlib import Path
from urllib.parse import parse_qs

MAX_BODY = 32 * 1024 * 1024
STAGE_ROOT = Path(__file__).resolve().parents[1]
DASHBOARD_ROOT = Path(os.environ.get("DASHBOARD_DIR", str(STAGE_ROOT / "dashboard")))

_FALLBACK_DASHBOARD = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Exposure Operations</title></head>
<body><main>
<h1>Exposure Operations</h1>
<p>The offline dashboard bundle is not present yet.</p>
<label>Operations token <input data-testid="dashboard-token" type="password"></label>
<button data-testid="dashboard-open">Open fleet</button>
<button data-testid="dashboard-refresh">Refresh</button>
<label>Ecosystem <select data-testid="exposures-ecosystem">
<option value=""></option><option value="plain">plain</option>
<option value="wren">wren</option><option value="heron">heron</option>
<option value="crane">crane</option></select></label>
<div data-testid="dashboard-error" hidden></div>
</main></body></html>"""


def build_app(state):
    """Build the ASGI application bound to ``state``."""

    async def app(scope, receive, send):
        if scope["type"] == "lifespan":
            while True:
                message = await receive()
                if message["type"] == "lifespan.startup":
                    await send({"type": "lifespan.startup.complete"})
                elif message["type"] == "lifespan.shutdown":
                    await send({"type": "lifespan.shutdown.complete"})
                    return
            return
        if scope["type"] != "http":
            return
        try:
            status, body, content_type = await _handle(scope, receive, state)
        except Exception as error:  # pylint: disable=broad-exception-caught
            body = {"error": {"code": "internal", "message": str(error)[:200]}}
            status = 500
            content_type = "application/json"
        await _respond(send, scope, status, body, content_type)

    return app


async def _handle(scope, receive, state):
    method = scope["method"]
    path = scope.get("path", "")
    if method == "GET" and (path == "/dashboard" or path.startswith("/dashboard/")):
        return _dashboard_file(path)

    headers = {}
    for raw_name, raw_value in scope.get("headers", ()):
        headers[raw_name.decode("latin-1").lower()] = raw_value.decode("latin-1")
    chunks = []
    size = 0
    while True:
        message = await receive()
        if message["type"] == "http.disconnect":
            return 400, {"error": {"code": "validation_failed",
                                   "message": "the client disconnected"}}, "application/json"
        piece = message.get("body", b"")
        size += len(piece)
        if size > MAX_BODY:
            return 413, {"error": {"code": "validation_failed",
                                   "message": "body too large"}}, "application/json"
        chunks.append(piece)
        if not message.get("more_body", False):
            break
    raw_body = b"".join(chunks)
    query = {}
    for name, values in parse_qs(scope.get("query_string", b"").decode("utf-8"),
                                 keep_blank_values=True).items():
        query[name] = values[0]
    status, body = state.dispatch(
        method, path, headers.get("authorization"), query, raw_body,
        headers.get("idempotency-key"))
    return status, body, "application/json"


def _dashboard_file(path: str) -> tuple:
    """Serve an offline dashboard file without allowing path traversal."""
    if path == "/dashboard":
        target = DASHBOARD_ROOT / "index.html"
        if not target.is_file():
            return 200, _FALLBACK_DASHBOARD, "text/html; charset=utf-8"
    else:
        relative = path[len("/dashboard/"):]
        if not relative or ".." in Path(relative).parts:
            return 404, {"error": {"code": "not_found", "message": "unknown asset"}}, \
                "application/json"
        target = DASHBOARD_ROOT / relative
        try:
            target.resolve().relative_to(DASHBOARD_ROOT.resolve())
        except ValueError:
            return 404, {"error": {"code": "not_found", "message": "unknown asset"}}, \
                "application/json"
        if not target.is_file():
            return 404, {"error": {"code": "not_found", "message": "unknown asset"}}, \
                "application/json"
    content_type = mimetypes.guess_type(str(target))[0] or "application/octet-stream"
    if content_type.startswith("text/") or content_type in ("application/javascript",
                                                             "application/json"):
        content_type += "; charset=utf-8"
    return 200, target.read_bytes(), content_type


async def _respond(send, scope, status, body, content_type="application/json"):
    if status == 204 or body is None:
        payload = b""
    elif isinstance(body, bytes):
        payload = body
    elif content_type.startswith("text/html") or content_type.startswith("text/css") \
            or content_type.startswith("text/javascript") \
            or content_type.startswith("application/javascript"):
        payload = str(body).encode("utf-8")
    else:
        payload = json.dumps(body, separators=(",", ":"),
                             ensure_ascii=True).encode("utf-8")
    headers = [(b"content-type", content_type.encode("ascii"))] if payload else []
    headers.append((b"content-length", str(len(payload)).encode("ascii")))
    headers.append((b"connection", b"keep-alive"))
    headers.append((b"cache-control", b"no-store"))
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": payload})
