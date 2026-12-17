"""Shared test setup for the Exposure service."""
import json
import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from app.core import State  # noqa: E402


@pytest.fixture
def state():
    """Return a freshly reset service with the standard test fleet."""
    fresh = State()
    fleet = {
        "teams": [
            {"team_id": "t1", "token": "team-token-t1"},
            {"team_id": "t2", "token": "team-token-t2"},
        ],
        "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]},
            {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [0]},
            {"deployment_id": "d3", "team_id": "t1", "criticality": 4, "windows": [0]},
        ],
        "feed_token": "feed-token",
        "scanner_token": "scanner-token",
        "ops_token": "ops-token",
    }
    status, body = fresh.dispatch("POST", "/_test/reset", None, {},
                                  json.dumps(fleet).encode(), None)
    assert status == 204, body
    return fresh
