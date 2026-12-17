"""Stage-2 regression checks: ecosystems, versions, yanks, freezes, shared slots,
Stage-1 import compatibility, and the offline dashboard contract."""
import asyncio
import hashlib
import json

import pytest

from app import persist
from app.core import State, body_hash
from app.httpapi import _dashboard_file, build_app
from app.versions import VersionError, order

FEED = "feed-token"
SCANNER = "scanner-token"
OPS = "ops-token"
T1 = "team-token-t1"
T2 = "team-token-t2"

FLEET = {
    "teams": [{"team_id": "t1", "token": T1}, {"team_id": "t2", "token": T2}],
    "deployments": [
        {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]},
        {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [0]},
    ],
    "feed_token": FEED,
    "scanner_token": SCANNER,
    "ops_token": OPS,
}


@pytest.fixture
def state():
    fresh = State()
    status, body = fresh.dispatch("POST", "/_test/reset", None, {},
                                  json.dumps(FLEET).encode(), None)
    assert status == 204, body
    return fresh


def call(state, method, path, bearer=None, body=None, idem=None, query=None):
    raw = json.dumps(body).encode() if body is not None else b""
    auth = f"Bearer {bearer}" if bearer else None
    return state.dispatch(method, path, auth, query or {}, raw, idem)


def post(state, path, bearer, body, idem):
    return call(state, "POST", path, bearer, body, idem)


def get(state, path, bearer, query=None):
    return call(state, "GET", path, bearer, None, None, query)


def error_of(response):
    status, body = response
    assert status >= 400, body
    return body["error"]["code"]


# ---- version grammars, equality and order --------------------------------------------------

@pytest.mark.parametrize("ecosystem,good,bad", [
    ("plain", ["0.0.0", "999999999.1.2"],
     ["01.0.0", "1.0", "1.0.0.0", "1.0.x"]),
    ("wren", ["1.4.0", "1.4.0-rc.2", "1.4.0+exp.7", "1.4.0-rc.2+exp.7"],
     ["1.4", "1.4.0-01", "1.4.0-", "1.4.0+"]),
    ("heron", ["2.0", "1.4.2", "1!0.3", "2.0rc1", "2.0.post3", "3.1.dev0"],
     ["1.2.3.4.5.6", "2.0alpha1", "2.0.post", "2.0rc1x"]),
    ("crane", ["1.2", "1.2-3", "2:0.9~rc1-1", "1.10+dfsg.1"],
     ["v1.2", "1:2:3", "1.2-", "1234567890.2"]),
])
def test_ecosystem_version_grammars(ecosystem, good, bad):
    for text in good:
        assert isinstance(order(ecosystem, text), tuple)
    for text in bad:
        with pytest.raises(VersionError):
            order(ecosystem, text)


def test_version_equality_is_semantic_not_textual():
    assert order("wren", "1.4.0+one") == order("wren", "1.4.0+two")
    assert order("heron", "2.0") == order("heron", "2.0.0")
    assert order("heron", "2.0") == order("heron", "2.0.0.0")
    assert order("crane", "1.2") == order("crane", "1.2-0")


def test_ecosystem_specific_ordering():
    assert order("wren", "1.0.0-alpha") < order("wren", "1.0.0-alpha.beta")
    assert order("wren", "1.0.0-alpha.beta") < order("wren", "1.0.0-alpha.1")
    assert order("wren", "1.0.0-rc.1") < order("wren", "1.0.0")
    assert order("heron", "1.0.dev1") < order("heron", "1.0a1")
    assert order("heron", "1.0b1") < order("heron", "1.0rc1")
    assert order("heron", "1.0rc1") < order("heron", "1.0")
    assert order("heron", "1.0") < order("heron", "1.0.post1")
    assert order("heron", "0!999.0") < order("heron", "1!0.0")
    assert order("crane", "1.0~rc1") < order("crane", "1.0")
    assert order("crane", "1.0") < order("crane", "1.0-1")


# ---- package identity is (ecosystem, package) ------------------------------------------------

def test_same_name_in_two_ecosystems_is_two_packages(state):
    assert post(state, "/releases", FEED,
                {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0},
                "rw")[0] == 201
    assert post(state, "/releases", FEED,
                {"ecosystem": "heron", "package": "libz", "version": "1.0", "day": 0},
                "rh")[0] == 201
    assert post(state, "/advisories", FEED,
                {"advisory_id": "AW", "ecosystem": "wren", "package": "libz",
                 "ranges": [{"introduced": None, "fixed": None}],
                 "severity": 20, "likelihood": 10, "day": 0}, "aw")[0] == 201
    assert post(state, "/advisories", FEED,
                {"advisory_id": "AH", "ecosystem": "heron", "package": "libz",
                 "ranges": [{"introduced": None, "fixed": None}],
                 "severity": 20, "likelihood": 10, "day": 0}, "ah")[0] == 201
    assert post(state, "/deployments/d1/scans", SCANNER,
                {"day": 0, "packages": [
                    {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                    {"ecosystem": "heron", "package": "libz", "version": "1.0"}]},
                "scan")[0] == 200
    exposure = get(state, "/exposures", OPS)[1]["exposures"]
    assert {(row["ecosystem"], row["package"], row["advisory_id"])
            for row in exposure} == {("wren", "libz", "AW"), ("heron", "libz", "AH")}
    packages = get(state, "/deployments/d1", OPS)[1]["deployment"]["packages"]
    assert packages == [
        {"ecosystem": "heron", "package": "libz", "version": "1.0"},
        {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
    ]


def test_ecosystem_defaults_to_plain_and_unknown_is_rejected(state):
    response = post(state, "/releases", FEED,
                    {"package": "libz", "version": "1.0.0", "day": 0}, "r")
    assert response == (201, {"release": {"ecosystem": "plain", "package": "libz",
                                         "version": "1.0.0", "day": 0}})
    assert error_of(post(state, "/releases", FEED,
                         {"ecosystem": "pip", "package": "libz",
                          "version": "1.0.0", "day": 0}, "bad")) == "validation_failed"
    assert error_of(get(state, "/exposures", OPS, {"ecosystem": "pip"})) \
        == "validation_failed"


def test_scan_versions_use_their_package_ecosystem(state):
    assert post(state, "/releases", FEED,
                {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 0},
                "r")[0] == 201
    # A heron release is known under an equivalent spelling.
    response = post(state, "/deployments/d1/scans", SCANNER,
                    {"day": 0, "packages": [
                        {"ecosystem": "heron", "package": "libz", "version": "2.0.0"}]},
                    "s")
    assert response[0] == 200
    assert response[1]["deployment"]["packages"] == [
        {"ecosystem": "heron", "package": "libz", "version": "2.0.0"}]


def test_release_equality_and_original_spelling(state):
    first = post(state, "/releases", FEED,
                 {"ecosystem": "wren", "package": "libz",
                  "version": "1.4.0+exp.7", "day": 0}, "r1")
    assert first[0] == 201
    assert error_of(post(state, "/releases", FEED,
                         {"ecosystem": "wren", "package": "libz",
                          "version": "1.4.0+other", "day": 0}, "r2")) \
        == "already_released"


def test_advisory_ranges_use_the_advisory_ecosystem(state):
    assert error_of(post(state, "/advisories", FEED,
                         {"advisory_id": "A1", "ecosystem": "heron",
                          "package": "libz",
                          "ranges": [{"introduced": "1.2.3.4.5.6", "fixed": "2.0.0"}],
                          "severity": 50, "likelihood": 10, "day": 0}, "a")) \
        == "validation_failed"


def test_exposure_ecosystem_filter(state):
    for ecosystem, version, advisory_id in (
            ("plain", "1.0.0", "AP"), ("wren", "1.0.0", "AW")):
        assert post(state, "/releases", FEED,
                    {"ecosystem": ecosystem, "package": "libz",
                     "version": version, "day": 0}, f"r-{ecosystem}")[0] == 201
        assert post(state, "/advisories", FEED,
                    {"advisory_id": advisory_id, "ecosystem": ecosystem,
                     "package": "libz", "ranges": [{"introduced": None, "fixed": None}],
                     "severity": 50, "likelihood": 10, "day": 0},
                    f"a-{ecosystem}")[0] == 201
    assert post(state, "/deployments/d1/scans", SCANNER,
                {"day": 0, "packages": [
                    {"ecosystem": "plain", "package": "libz", "version": "1.0.0"},
                    {"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]},
                "s")[0] == 200
    plain = get(state, "/exposures", OPS, {"ecosystem": "plain"})[1]["exposures"]
    wren = get(state, "/exposures", OPS, {"ecosystem": "wren"})[1]["exposures"]
    assert [row["advisory_id"] for row in plain] == ["AP"]
    assert [row["advisory_id"] for row in wren] == ["AW"]


# ---- yanks and freezes ------------------------------------------------------------------------

def test_yank_uses_release_spelling_and_blocks_plans(state):
    assert post(state, "/releases", FEED,
                {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0},
                "r1")[0] == 201
    assert post(state, "/releases", FEED,
                {"ecosystem": "wren", "package": "libz", "version": "1.2.0", "day": 0},
                "r2")[0] == 201
    assert post(state, "/advisories", FEED,
                {"advisory_id": "A1", "ecosystem": "wren", "package": "libz",
                 "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                 "severity": 50, "likelihood": 10, "day": 0}, "a")[0] == 201
    assert post(state, "/deployments/d1/scans", SCANNER,
                {"day": 0, "packages": [
                    {"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]},
                "s")[0] == 200
    yank = post(state, "/yanks", FEED,
                {"ecosystem": "wren", "package": "libz", "version": "1.2.0", "day": 1},
                "y")
    assert yank == (200, {"yank": {"ecosystem": "wren", "package": "libz",
                                   "version": "1.2.0", "day": 1}})
    assert error_of(post(state, "/yanks", FEED,
                         {"ecosystem": "wren", "package": "libz",
                          "version": "1.2.0", "day": 1}, "y2")) == "already_yanked"
    plan = post(state, "/plans", OPS, {"day": 1, "slots": 2}, "p")[1]["plan"]
    assert plan["upgrades"] == []
    # A scan may still report a yanked release.
    assert post(state, "/deployments/d1/scans", SCANNER,
                {"day": 1, "packages": [
                    {"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]},
                "s2")[0] == 200


def test_yank_unknown_release(state):
    assert error_of(post(state, "/yanks", FEED,
                         {"package": "libz", "version": "1.0.0", "day": 0}, "y")) \
        == "unknown_release"


def test_freeze_ownership_and_plan_exclusion(state):
    assert post(state, "/releases", FEED,
                {"package": "libz", "version": "1.0.0", "day": 0}, "r1")[0] == 201
    assert post(state, "/releases", FEED,
                {"package": "libz", "version": "1.2.0", "day": 0}, "r2")[0] == 201
    assert post(state, "/advisories", FEED,
                {"advisory_id": "A1", "package": "libz",
                 "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                 "severity": 50, "likelihood": 10, "day": 0}, "a")[0] == 201
    assert post(state, "/deployments/d1/scans", SCANNER,
                {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]},
                "s")[0] == 200
    # Another team's deployment is hidden, not forbidden.
    assert error_of(post(state, "/freezes", T2,
                         {"deployment_id": "d1", "from": 0, "until": 0, "day": 0},
                         "f1")) == "not_found"
    assert post(state, "/freezes", T1,
                {"deployment_id": "d1", "from": 0, "until": 0, "day": 0},
                "f2") == (201, {"freeze": {"deployment_id": "d1", "from": 0,
                                           "until": 0, "day": 0}})
    plan = post(state, "/plans", OPS, {"day": 0, "slots": 2}, "p")[1]["plan"]
    assert plan["upgrades"] == []


def test_freeze_time_validation_and_precedence(state):
    assert error_of(post(state, "/freezes", T1,
                         {"deployment_id": "d1", "from": 0, "until": 1, "day": 1},
                         "f")) == "validation_failed"
    assert error_of(post(state, "/freezes", T1,
                         {"deployment_id": "d1", "from": 2, "until": 1, "day": 1},
                         "f")) == "validation_failed"
    # Body validation precedes the domain-state lookup.
    assert error_of(post(state, "/freezes", T1,
                         {"deployment_id": "ghost", "from": 0, "until": 0,
                          "day": 0, "extra": 1}, "f")) == "validation_failed"


# ---- shared slots ------------------------------------------------------------------------------

def test_non_plain_same_version_shares_one_slot(state):
    for version in ("1.0", "2.0"):
        assert post(state, "/releases", FEED,
                    {"ecosystem": "heron", "package": "libz", "version": version,
                     "day": 0}, f"r-{version}")[0] == 201
    assert post(state, "/advisories", FEED,
                {"advisory_id": "A1", "ecosystem": "heron", "package": "libz",
                 "ranges": [{"introduced": "1.0", "fixed": "2.0"}],
                 "severity": 50, "likelihood": 10, "day": 0}, "a")[0] == 201
    for deployment in ("d1", "d2"):
        assert post(state, f"/deployments/{deployment}/scans", SCANNER,
                    {"day": 0, "packages": [
                        {"ecosystem": "heron", "package": "libz", "version": "1.0"}]},
                    f"s-{deployment}")[0] == 200
    upgrades = post(state, "/plans", OPS, {"day": 0, "slots": 1}, "p")[1]["plan"]["upgrades"]
    assert upgrades == [
        {"deployment_id": "d1", "ecosystem": "heron", "package": "libz", "version": "2.0"},
        {"deployment_id": "d2", "ecosystem": "heron", "package": "libz", "version": "2.0"},
    ]


def test_plain_upgrades_each_take_a_slot(state):
    for version in ("1.0.0", "2.0.0"):
        assert post(state, "/releases", FEED,
                    {"package": "libz", "version": version, "day": 0},
                    f"r-{version}")[0] == 201
    assert post(state, "/advisories", FEED,
                {"advisory_id": "A1", "package": "libz",
                 "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                 "severity": 50, "likelihood": 10, "day": 0}, "a")[0] == 201
    for deployment in ("d1", "d2"):
        assert post(state, f"/deployments/{deployment}/scans", SCANNER,
                    {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]},
                    f"s-{deployment}")[0] == 200
    upgrades = post(state, "/plans", OPS, {"day": 0, "slots": 1}, "p")[1]["plan"]["upgrades"]
    assert len(upgrades) == 1
    assert upgrades[0]["ecosystem"] == "plain"


# ---- Stage-1 import ----------------------------------------------------------------------------

def stage1_document():
    request_body = {"package": "libz", "version": "1.0.0", "day": 0}
    response_body = {"release": {"package": "libz", "version": "1.0.0", "day": 0}}
    payload = {
        "watermark": 2,
        "teams": {"t1": {"team_id": "t1", "token": T1}},
        "deployments": {"d1": {"deployment_id": "d1", "team_id": "t1",
                               "settings": [[0, 3, [0]]],
                               "running": {"libz": "1.0.0"}, "last_scan_day": 1}},
        "releases": {"libz": ["1.0.0", "1.2.0"]},
        "advisories": {"A1": {"advisory_id": "A1", "package": "libz",
                              "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                              "ranges_echo": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                              "severity": 75, "likelihood": 120,
                              "published_day": 2, "exploited_day": None}},
        "exposures": [["d1", "A1", {"version": "1.0.0", "opened_day": 2, "fix_by": 32}]],
        "plans": [],
        "idempotency": [[["feed", "old-key"], {"path": "/releases",
                                               "hash": body_hash(request_body),
                                               "status": 201, "body": response_body}]],
        "tokens_held": sorted([FEED, SCANNER, OPS, T1]),
        "caller_tokens": {"feed": FEED, "scanner": SCANNER, "ops": OPS, "team:t1": T1},
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=True).encode("utf-8")
    return {"marker": "exposure-stage1-exposure-service", "version": 1,
            "checksum": hashlib.sha256(encoded).hexdigest(), "state": payload}


def test_stage1_import_converts_to_plain_and_preserves_replays():
    restored = State()
    document = stage1_document()
    assert call(restored, "POST", "/_test/import", None, document)[0] == 204
    assert restored.watermark == 2
    exposure = get(restored, "/exposures", OPS)[1]["exposures"][0]
    assert exposure["ecosystem"] == "plain"
    assert exposure["package"] == "libz"
    deployment = get(restored, "/deployments/d1", OPS)[1]["deployment"]
    assert deployment["packages"] == [
        {"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]
    advisory = get(restored, "/advisories/A1", OPS)[1]["advisory"]
    assert advisory["ecosystem"] == "plain"
    # A response completed before the export replays exactly, without Stage-2 fields.
    replay = post(restored, "/releases", FEED,
                  {"package": "libz", "version": "1.0.0", "day": 0}, "old-key")
    assert replay == (201, {"release": {"package": "libz", "version": "1.0.0", "day": 0}})
    # New Stage-2 responses carry the ecosystem.
    fresh = post(restored, "/releases", FEED,
                 {"package": "other", "version": "2.0.0", "day": 2}, "new")
    assert fresh[1]["release"]["ecosystem"] == "plain"


# ---- durability of the Stage-2 additions --------------------------------------------------------

def test_yanks_and_freezes_survive_restart(tmp_path):
    state = State()
    persist.attach(state, str(tmp_path / "store"))
    assert call(state, "POST", "/_test/reset", None, FLEET)[0] == 204
    assert post(state, "/releases", FEED,
                {"package": "libz", "version": "1.0.0", "day": 0}, "r1")[0] == 201
    assert post(state, "/releases", FEED,
                {"package": "libz", "version": "2.0.0", "day": 0}, "r2")[0] == 201
    assert post(state, "/yanks", FEED,
                {"package": "libz", "version": "2.0.0", "day": 0}, "y")[0] == 200
    assert post(state, "/freezes", T1,
                {"deployment_id": "d1", "from": 0, "until": 1, "day": 0},
                "f")[0] == 201
    state.journal.close()

    revived = State()
    persist.attach(revived, str(tmp_path / "store"))
    assert revived.yanked[("plain", "libz")][0]["version"] == "2.0.0"
    assert revived.freezes["d1"][0]["until"] == 1
    assert post(revived, "/yanks", FEED,
                {"package": "libz", "version": "2.0.0", "day": 0}, "y2") [0] == 409


# ---- HTTP and dashboard ------------------------------------------------------------------------

def test_http_surface_emits_asgi_bytes_headers():
    app = build_app(State())
    sent = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        sent.append(message)

    scope = {
        "type": "http", "method": "GET", "path": "/health",
        "headers": [], "query_string": b"",
    }
    asyncio.run(app(scope, receive, send))
    assert sent[0]["type"] == "http.response.start"
    assert sent[0]["status"] == 200
    assert all(isinstance(name, bytes) and isinstance(value, bytes)
               for name, value in sent[0]["headers"])
    assert sent[1]["body"] == b'{"status":"ok"}'


def test_dashboard_is_offline_and_exposes_the_required_contract():
    status, body, content_type = _dashboard_file("/dashboard")
    assert status == 200
    assert content_type.startswith("text/html")
    text = body.decode("utf-8")
    required = [
        "dashboard-token", "dashboard-open", "dashboard-refresh", "dashboard-error",
        "exposures-ecosystem", "exposures",
    ]
    for testid in required:
        assert testid in text
    # Summary and exposure test ids are generated client-side from these templates.
    assert "summary-${name}" in text
    for name in ("day", "open-exposures", "overdue", "exploited-open", "risk"):
        assert f'metric("{name}"' in text
    assert "exposure-${row.deployment_id}/${row.advisory_id}" in text
    assert "exposure-${row.deployment_id}/${row.advisory_id}-package" in text
    assert "exposure-${row.deployment_id}/${row.advisory_id}-version" in text
    assert "exposure-${row.deployment_id}/${row.advisory_id}-due" in text
    assert "exposure-${row.deployment_id}/${row.advisory_id}-state" in text
    assert "https://" not in text
    assert "http://" not in text
