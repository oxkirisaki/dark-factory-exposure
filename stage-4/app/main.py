"""Service entrypoint: load durable state, then serve on 0.0.0.0:$PORT.

State is loaded before the socket is served, so a 200 from /health means the
service is ready to answer every endpoint (spec §4.1). No outbound network is
used at run time.
"""
from __future__ import annotations

import os
import sys


def main() -> None:
    from . import persist
    from .core import State
    from .httpapi import build_app

    state = State()
    state_dir = os.environ.get("STATE_DIR", "state")
    persist.attach(state, state_dir)

    import uvicorn

    port = int(os.environ.get("PORT", "8080"))
    uvicorn.run(build_app(state), host="0.0.0.0", port=port,
                log_level="warning", access_log=False, lifespan="on")


if __name__ == "__main__":
    main()
