"""The HTTP surface: a minimal ASGI app over uvicorn.

All routing, checking and answering lives in `core.State.dispatch`; this
layer only speaks HTTP: it reads the request, calls the state machine, and
serializes the (status, json_body) it gets back. A 204 carries no body; every
other response is JSON.
"""
from __future__ import annotations

import json
from urllib.parse import parse_qs

MAX_BODY = 32 * 1024 * 1024   # generous; the spec's bodies are tiny


def build_app(state):
    """Build the ASGI application bound to `state`."""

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
            status, body = await _handle(scope, receive, state)
        except Exception as error:  # pylint: disable=broad-exception-caught
            # The state machine answers every documented failure; a bug here
            # must never take the server down or leave a request unanswered.
            body = {"error": {"code": "internal", "message": str(error)[:200]}}
            status = 500
        await _respond(send, scope, status, body)

    return app


async def _handle(scope, receive, state):
    headers = {}
    for raw_name, raw_value in scope.get("headers", ()):
        headers[raw_name.decode("latin-1").lower()] = raw_value.decode("latin-1")
    chunks = []
    size = 0
    while True:
        message = await receive()
        if message["type"] == "http.disconnect":
            return 400, {"error": {"code": "validation_failed",
                                   "message": "the client disconnected"}}
        piece = message.get("body", b"")
        size += len(piece)
        if size > MAX_BODY:
            return 413, {"error": {"code": "validation_failed",
                                   "message": "body too large"}}
        chunks.append(piece)
        if not message.get("more_body", False):
            break
    raw_body = b"".join(chunks)
    query = {}
    for name, values in parse_qs(scope.get("query_string", b"").decode("utf-8"),
                                 keep_blank_values=True).items():
        query[name] = values[0]
    status, body = state.dispatch(
        scope["method"], scope["path"], headers.get("authorization"),
        query, raw_body, headers.get("idempotency-key"))
    return status, body


async def _respond(send, scope, status, body):
    if status == 204 or body is None:
        payload = b""
    else:
        payload = json.dumps(body, separators=(",", ":"),
                             ensure_ascii=True).encode("utf-8")
    headers = [("content-type", "application/json")] if payload else []
    headers.append(("content-length", str(len(payload))))
    headers.append(("connection", "keep-alive"))
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": payload})
