"""Stage-1 engine checks: every MUST of the spec, at the state machine level.

The HTTP layer is a thin skin over `State.dispatch`; these checks pin the
spec's rules where they live: the request check order, exact validation,
idempotency semantics, exposure lifecycle, plan legality and maximality,
token rotation, reset/import, and the risk arithmetic.
"""
import json

import pytest

from app.core import State

FEED = "feed-token"
SCANNER = "scanner-token"
OPS = "ops-token"
T1 = "team-token-t1"
T2 = "team-token-t2"

FLEET = {
    "teams": [{"team_id": "t1", "token": T1}, {"team_id": "t2", "token": T2}],
    "deployments": [
        {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]},
        {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [0, 3]},
        {"deployment_id": "d3", "team_id": "t1", "criticality": 1,
         "windows": [0, 1, 2, 3, 4, 5, 6]},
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


# ---- §4.1 health and the error envelope --------------------------------------------------

def test_health(state):
    assert call(state, "GET", "/health")[0] == 200


def test_error_envelope_shape(state):
    status, body = call(state, "GET", "/summary", "no-such-token")
    assert status == 401
    assert set(body) == {"error"}
    assert set(body["error"]) == {"code", "message"}
    assert body["error"]["code"] == "unauthenticated"


# ---- §4.4 the request check order ---------------------------------------------------------

def test_order_token_before_permission(state):
    # an unknown token is 401 even where the caller also lacks permission
    assert error_of(call(state, "POST", "/plans", "ghost", {"day": 0, "slots": 1}, "k")) \
        == "unauthenticated"


def test_order_permission_before_path_id(state):
    # a team may not post plans at all: 403 beats any path-id check
    assert error_of(call(state, "POST", "/plans", T1, {"day": 0, "slots": 1}, "k")) \
        == "forbidden"
    # another team's deployment is 404, never 403
    assert error_of(get(state, "/deployments/d2", T1)) == "not_found"


def test_order_path_id_before_body(state):
    # unknown deployment: 404 beats a malformed body
    assert error_of(post(state, "/deployments/nope/scans", SCANNER,
                         {"day": -1, "packages": "broken"}, "k")) == "not_found"


def test_order_body_before_replay_and_stale(state):
    post(state, "/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 5},
         "r1")
    assert state.watermark == 5
    # a stale day with a bad body: the body fails first (422, not 409 stale_time)
    assert error_of(post(state, "/releases", FEED,
                         {"package": "libz", "version": 9, "day": 1}, "r2")) \
        == "validation_failed"
    # a stale day with a valid body but a reused key: the reuse check beats stale_time
    assert error_of(post(state, "/releases", FEED,
                         {"package": "libz", "version": "2.0.0", "day": 1}, "r1")) \
        == "idempotency_key_reuse"


def test_order_replay_before_stale(state):
    post(state, "/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 5},
         "r1")
    post(state, "/releases", FEED, {"package": "libq", "version": "1.0.0", "day": 9},
         "r2")
    assert state.watermark == 9
    # the day-5 request is now stale, but its key replays the first response
    status, body = post(state, "/releases", FEED,
                        {"package": "libz", "version": "1.0.0", "day": 5}, "r1")
    assert status == 201 and body["release"]["version"] == "1.0.0"


# ---- §3 versions, ranges, names, days ------------------------------------------------------

@pytest.mark.parametrize("bad", ["01.2.3", "1.2", "1.2.3.4", "1.2.x", "-1.0.0", "",
                                 "1.2.3 ", " 1.2.3", "1.02.3", "1.2.3000000000",
                                 "a.b.c", "1.2.-3", None, 5, True])
def test_version_grammar(state, bad):
    body = {"package": "libz", "version": bad, "day": 0}
    if bad is None:
        body["version"] = None
    assert error_of(post(state, "/releases", FEED, body, f"v-{bad!r}")) \
        == "validation_failed"


@pytest.mark.parametrize("good", ["0.0.0", "1.2.3", "999999999.0.0",
                                  "1.10.0", "0.0.1"])
def test_version_grammar_good(state, good):
    assert post(state, "/releases", FEED,
                {"package": "libz", "version": good, "day": 0}, f"g-{good}")[0] == 201


def test_versions_compare_as_numbers(state):
    for version in ("1.9.0", "1.10.0", "2.0.0"):
        assert post(state, "/releases", FEED,
                    {"package": "libz", "version": version, "day": 0},
                    f"n-{version}")[0] == 201
    post(state, "/advisories", FEED,
         {"advisory_id": "A1", "package": "libz",
          "ranges": [{"introduced": "1.0.0", "fixed": "1.10.0"}],
          "severity": 50, "likelihood": 10, "day": 0}, "a1")
    # 1.10.0 > 1.9.0: a plan target of 1.10.0 must be newer than running 1.9.0
    post(state, "/deployments/d1/scans", SCANNER,
         {"day": 0, "packages": [{"package": "libz", "version": "1.9.0"}]}, "s1")
    status, body = post(state, "/plans", OPS, {"day": 0, "slots": 1}, "p1")
    assert status == 201
    assert body["plan"]["upgrades"] == [{"deployment_id": "d1", "ecosystem": "plain", "package": "libz",
                                         "version": "1.10.0"}]


@pytest.mark.parametrize("ranges,ok", [
    ([{"introduced": None, "fixed": None}], True),          # P4: matches everything
    ([{"introduced": "1.0.0", "fixed": "2.0.0"}], True),
    ([{"introduced": "2.0.0", "fixed": "1.0.0"}], False),   # introduced must be older
    ([{"introduced": "1.0.0", "fixed": "1.0.0"}], False),
    ([{"introduced": "1.0.0", "fixed": None}], True),
    ([{"introduced": None, "fixed": "1.0.0"}], True),
    ([], False),                                             # 1..10 ranges
    ([{"introduced": "1.0.0", "fixed": "2.0.0"},
      {"introduced": "3.0.0", "fixed": "4.0.0"}] * 6, False),  # more than 10
])
def test_range_validation(state, ranges, ok):
    body = {"advisory_id": "A1", "package": "libz", "ranges": ranges,
            "severity": 50, "likelihood": 10, "day": 0}
    status, _ = post(state, "/advisories", FEED, body, "r")
    assert (status == 201) is ok


@pytest.mark.parametrize("bad", [-1, 1.0, "3", True, None, 3.5])
def test_day_must_be_integer(state, bad):
    assert error_of(post(state, "/releases", FEED,
                         {"package": "libz", "version": "1.0.0", "day": bad}, "d")) \
        == "validation_failed"


def test_package_name_grammar(state):
    for bad in ("LibZ", "-libz", "lib_z", "lib z", "", "lib" + "z" * 64):
        assert error_of(post(state, "/releases", FEED,
                             {"package": bad, "version": "1.0.0", "day": 0}, "p")) \
            == "validation_failed"
    assert post(state, "/releases", FEED,
                {"package": "a1-b2", "version": "1.0.0", "day": 0}, "p2")[0] == 201


# ---- §12 idempotency -------------------------------------------------------------------------

def test_replay_is_byte_faithful(state):
    first = post(state, "/releases", FEED,
                 {"package": "libz", "version": "1.0.0", "day": 0}, "k1")
    again = post(state, "/releases", FEED,
                 {"package": "libz", "version": "1.0.0", "day": 0}, "k1")
    assert again == first
    # whitespace and key order do not matter: structural equality
    raw = b'{ "day": 0, "version": "1.0.0",\n "package": "libz" }'
    status, body = state.dispatch("POST", "/releases", f"Bearer {FEED}", {}, raw, "k1")
    assert (status, body) == first


def test_replay_of_refusals(state):
    # a genuine refusal on a fresh key is stored, and its repeat replays it
    first = post(state, "/releases", FEED,
                 {"package": "libz", "version": "1.0.0", "day": 0}, "k1")
    assert first[0] == 201
    refusal = post(state, "/releases", FEED,
                   {"package": "libz", "version": "1.0.0", "day": 1}, "k2")
    assert error_of(refusal) == "already_released"
    again = post(state, "/releases", FEED,
                 {"package": "libz", "version": "1.0.0", "day": 1}, "k2")
    assert again == refusal
    # a stale refusal is stored too, and replays even once the day is past
    post(state, "/releases", FEED, {"package": "libq", "version": "1.0.0", "day": 9},
         "k3")
    stale = post(state, "/releases", FEED,
                 {"package": "libq", "version": "2.0.0", "day": 4}, "k4")
    assert error_of(stale) == "stale_time"
    replayed = post(state, "/releases", FEED,
                    {"package": "libq", "version": "2.0.0", "day": 4}, "k4")
    assert replayed == stale


def test_key_reuse_across_bodies_and_paths(state):
    post(state, "/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 0},
         "k")
    assert error_of(post(state, "/releases", FEED,
                         {"package": "libz", "version": "2.0.0", "day": 0}, "k")) \
        == "idempotency_key_reuse"
    assert error_of(post(state, "/advisories", FEED,
                         {"advisory_id": "A1", "package": "libz",
                          "ranges": [{"introduced": None, "fixed": None}],
                          "severity": 1, "likelihood": 1, "day": 0}, "k")) \
        == "idempotency_key_reuse"


def test_keys_are_scoped_to_the_caller_across_rotation(state):
    post(state, "/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 0},
         "shared")
    post(state, "/tokens", OPS, {"role": "feed", "token": "feed-2", "day": 0}, "t")
    # the new feed token keeps the caller's keys: the key replays, not a reuse error
    status, body = post(state, "/releases", "feed-2",
                        {"package": "libz", "version": "1.0.0", "day": 0}, "shared")
    assert status == 201
    # another caller may use the same key independently
    assert post(state, "/plans", OPS, {"day": 0, "slots": 0}, "shared")[0] == 201


def test_idempotency_key_header_validation(state):
    body = {"package": "libz", "version": "1.0.0", "day": 0}
    assert error_of(post(state, "/releases", FEED, body, None)) == "validation_failed"
    assert error_of(post(state, "/releases", FEED, body, "")) == "validation_failed"
    assert error_of(post(state, "/releases", FEED, body, "k" * 201)) \
        == "validation_failed"
    assert post(state, "/releases", FEED, body, "k" * 200)[0] == 201


def test_repeated_json_keys(state):
    raw = b'{"package": "libz", "package": "libq", "version": "1.0.0", "day": 0}'
    assert error_of((state.dispatch("POST", "/releases", f"Bearer {FEED}", {}, raw, "k"))) \
        == "validation_failed"
    raw = (b'{"advisory_id": "A1", "package": "libz", "ranges": '
           b'[{"introduced": "1.0.0", "introduced": "1.0.0", "fixed": null}], '
           b'"severity": 1, "likelihood": 1, "day": 0}')
    assert error_of((state.dispatch("POST", "/advisories", f"Bearer {FEED}", {},
                                    raw, "k2"))) == "validation_failed"


# ---- §3/§8 stale_time -------------------------------------------------------------------------

def test_stale_time_changes_nothing_and_rises_only_on_success(state):
    post(state, "/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 5},
         "r1")
    assert state.watermark == 5
    status, body = post(state, "/releases", FEED,
                        {"package": "libq", "version": "1.0.0", "day": 4}, "r2")
    assert error_of((status, body)) == "stale_time"
    assert state.watermark == 5
    assert ("plain", "libq") not in state.release_orders
    # the same day again is fine
    assert post(state, "/releases", FEED,
                {"package": "libq", "version": "1.0.0", "day": 5}, "r3")[0] == 201


# ---- §6 releases ------------------------------------------------------------------------------

def test_release_lifecycle(state):
    assert post(state, "/releases", FEED,
                {"package": "libz", "version": "1.0.0", "day": 0}, "r1")[0] == 201
    assert error_of(post(state, "/releases", FEED,
                         {"package": "libz", "version": "1.0.0", "day": 1}, "r2")) \
        == "already_released"


# ---- §7 advisories -----------------------------------------------------------------------------

def test_advisory_echo_and_retroactive_opening(state):
    post(state, "/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 0},
         "r1")
    post(state, "/deployments/d1/scans", SCANNER,
         {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}, "s1")
    status, body = post(state, "/advisories", FEED,
                        {"advisory_id": "A1", "package": "libz",
                         "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                         "severity": 75, "likelihood": 100, "day": 3}, "a1")
    assert status == 201
    assert body["advisory"] == {"advisory_id": "A1", "ecosystem": "plain", "package": "libz",
                                "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                                "severity": 75, "likelihood": 100,
                                "published_day": 3, "exploited_day": None,
                                "amended_day": None, "withdrawn_day": None}
    # the publication opened an exposure retroactively, as of day 3
    status, body = get(state, "/exposures", OPS)
    assert body["exposures"][0]["opened_day"] == 3
    assert body["exposures"][0]["fix_by"] == 33
    assert error_of(post(state, "/advisories", FEED,
                         {"advisory_id": "A1", "package": "libz",
                          "ranges": [{"introduced": None, "fixed": None}],
                          "severity": 1, "likelihood": 1, "day": 4}, "a2")) \
        == "already_exists"


def test_advisory_package_needs_no_release(state):
    assert post(state, "/advisories", FEED,
                {"advisory_id": "A1", "package": "never-released",
                 "ranges": [{"introduced": None, "fixed": None}],
                 "severity": 50, "likelihood": 10, "day": 0}, "a1")[0] == 201


def test_exploited(state):
    post(state, "/advisories", FEED,
         {"advisory_id": "A1", "package": "libz",
          "ranges": [{"introduced": None, "fixed": None}],
          "severity": 50, "likelihood": 10, "day": 0}, "a1")
    status, body = post(state, "/advisories/A1/exploited", FEED, {"day": 9}, "e1")
    assert status == 200 and body["advisory"]["exploited_day"] == 9
    assert error_of(post(state, "/advisories/A1/exploited", FEED, {"day": 10}, "e2")) \
        == "already_exploited"
    assert error_of(post(state, "/advisories/A2/exploited", FEED, {"day": 9}, "e3")) \
        == "not_found"


# ---- §8 scans ------------------------------------------------------------------------------------

def test_scan_replaces_and_closes(state):
    for version in ("1.0.0", "1.2.0"):
        post(state, "/releases", FEED,
             {"package": "libz", "version": version, "day": 0}, f"r-{version}")
    post(state, "/advisories", FEED,
         {"advisory_id": "A1", "package": "libz",
          "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
          "severity": 75, "likelihood": 100, "day": 0}, "a1")
    post(state, "/deployments/d1/scans", SCANNER,
         {"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]}, "s1")
    assert len(get(state, "/exposures", OPS)[1]["exposures"]) == 1
    # an empty list means it runs nothing: all exposures close
    post(state, "/deployments/d1/scans", SCANNER, {"day": 2, "packages": []}, "s2")
    assert get(state, "/exposures", OPS)[1]["exposures"] == []


def test_scan_unknown_release_and_duplicates(state):
    post(state, "/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 0},
         "r1")
    assert error_of(post(state, "/deployments/d1/scans", SCANNER,
                         {"day": 0, "packages":
                          [{"package": "libz", "version": "9.9.9"}]}, "s1")) \
        == "unknown_release"
    assert error_of(post(state, "/deployments/d1/scans", SCANNER,
                         {"day": 0, "packages":
                          [{"package": "libz", "version": "1.0.0"},
                           {"package": "libz", "version": "1.0.0"}]}, "s2")) \
        == "validation_failed"
    # a refused scan changed nothing
    record = get(state, "/deployments/d1", OPS)[1]["deployment"]
    assert record["packages"] == [] and record["last_scan_day"] is None


def test_exposure_version_updates_while_held_but_fix_by_holds(state):
    for version in ("1.0.0", "1.1.0", "1.5.0", "2.0.0"):
        post(state, "/releases", FEED,
             {"package": "libz", "version": version, "day": 0}, f"r-{version}")
    post(state, "/advisories", FEED,
         {"advisory_id": "A1", "package": "libz",
          "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
          "severity": 75, "likelihood": 100, "day": 0}, "a1")
    post(state, "/deployments/d1/scans", SCANNER,
         {"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]}, "s1")
    first = get(state, "/exposures", OPS)[1]["exposures"][0]
    # still exposed at a newer vulnerable version: same exposure, new version,
    # fix_by unchanged (rule 5)
    post(state, "/deployments/d1/scans", SCANNER,
         {"day": 4, "packages": [{"package": "libz", "version": "1.5.0"}]}, "s2")
    second = get(state, "/exposures", OPS)[1]["exposures"][0]
    assert second["version"] == "1.5.0"
    assert second["opened_day"] == first["opened_day"] == 1
    assert second["fix_by"] == first["fix_by"] == 31
    # close, then hold again: a NEW exposure with a fresh opened_day and fix_by
    post(state, "/deployments/d1/scans", SCANNER,
         {"day": 5, "packages": [{"package": "libz", "version": "2.0.0"}]}, "s3")
    assert get(state, "/exposures", OPS)[1]["exposures"] == []
    post(state, "/deployments/d1/scans", SCANNER,
         {"day": 6, "packages": [{"package": "libz", "version": "1.5.0"}]}, "s4")
    reopened = get(state, "/exposures", OPS)[1]["exposures"][0]
    assert reopened["opened_day"] == 6 and reopened["fix_by"] == 36


# ---- §8.4/§8.6 deployment reads and changes ------------------------------------------------------

def test_deployment_record(state):
    post(state, "/releases", FEED, {"package": "libq", "version": "2.0.0", "day": 0},
         "r1")
    post(state, "/releases", FEED, {"package": "liba", "version": "1.0.0", "day": 0},
         "r2")
    record = get(state, "/deployments/d1", T1)[1]["deployment"]
    assert record == {"deployment_id": "d1", "team_id": "t1", "criticality": 3,
                      "windows": [0], "packages": [], "last_scan_day": None}
    post(state, "/deployments/d1/scans", SCANNER,
         {"day": 2, "packages": [{"package": "libq", "version": "2.0.0"},
                                 {"package": "liba", "version": "1.0.0"}]}, "s1")
    record = get(state, "/deployments/d1", OPS)[1]["deployment"]
    assert [p["package"] for p in record["packages"]] == ["liba", "libq"]
    assert record["last_scan_day"] == 2


def test_change_criticality_only_keeps_windows(state):
    post(state, "/deployments/d1/changes", OPS,
         {"day": 3, "criticality": 5}, "c1")
    record = get(state, "/deployments/d1", OPS)[1]["deployment"]
    assert record["criticality"] == 5 and record["windows"] == [0]


def test_change_does_not_move_fix_by(state):
    post(state, "/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 0},
         "r1")
    post(state, "/advisories", FEED,
         {"advisory_id": "A1", "package": "libz",
          "ranges": [{"introduced": "1.0.0", "fixed": None}],
          "severity": 95, "likelihood": 10, "day": 0}, "a1")
    post(state, "/deployments/d1/scans", SCANNER,
         {"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]}, "s1")
    before = get(state, "/exposures", OPS)[1]["exposures"][0]["fix_by"]
    post(state, "/deployments/d1/changes", OPS,
         {"day": 2, "criticality": 4, "windows": [1, 4]}, "c1")
    after = get(state, "/exposures", OPS)[1]["exposures"][0]["fix_by"]
    assert before == after == 8


def test_change_validation(state):
    assert error_of(post(state, "/deployments/d1/changes", OPS, {"day": 1}, "c0")) \
        == "validation_failed"
    assert error_of(post(state, "/deployments/d1/changes", OPS,
                         {"day": 1, "criticality": 0}, "c1")) == "validation_failed"
    assert error_of(post(state, "/deployments/d1/changes", OPS,
                         {"day": 1, "criticality": 6}, "c2")) == "validation_failed"
    assert error_of(post(state, "/deployments/d1/changes", OPS,
                         {"day": 1, "windows": []}, "c3")) == "validation_failed"
    assert error_of(post(state, "/deployments/d1/changes", OPS,
                         {"day": 1, "windows": [0, 0]}, "c4")) == "validation_failed"
    assert error_of(post(state, "/deployments/d1/changes", OPS,
                         {"day": 1, "windows": [7]}, "c5")) == "validation_failed"


# ---- §9 exposures listing ------------------------------------------------------------------------

def open_one(state):
    post(state, "/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 0},
         "r1")
    post(state, "/advisories", FEED,
         {"advisory_id": "A1", "package": "libz",
          "ranges": [{"introduced": None, "fixed": None}],
          "severity": 50, "likelihood": 10, "day": 0}, "a1")
    post(state, "/deployments/d1/scans", SCANNER,
         {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}, "s1")


def test_exposure_ordering_and_pagination(state):
    post(state, "/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 0},
         "r1")
    for number in range(5):
        post(state, "/advisories", FEED,
             {"advisory_id": f"A{number}", "package": "libz",
              "ranges": [{"introduced": None, "fixed": None}],
              "severity": 50, "likelihood": 10, "day": 0}, f"a{number}")
    post(state, "/deployments/d1/scans", SCANNER,
         {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}, "s1")
    status, body = get(state, "/exposures", OPS, {"limit": 2})
    assert status == 200 and body["has_more"] is True
    assert [e["advisory_id"] for e in body["exposures"]] == ["A0", "A1"]
    status, body = get(state, "/exposures", OPS,
                       {"limit": 2, "after": "d1/A1"})
    assert [e["advisory_id"] for e in body["exposures"]] == ["A2", "A3"]
    assert body["has_more"] is True
    status, body = get(state, "/exposures", OPS,
                       {"limit": 2, "after": "d1/A3"})
    assert [e["advisory_id"] for e in body["exposures"]] == ["A4"]
    assert body["has_more"] is False


def test_exposure_query_validation(state):
    open_one(state)
    assert error_of(get(state, "/exposures", OPS, {"limit": 0})) == "validation_failed"
    assert error_of(get(state, "/exposures", OPS, {"limit": 501})) \
        == "validation_failed"
    assert error_of(get(state, "/exposures", OPS, {"limit": "x"})) \
        == "validation_failed"
    assert error_of(get(state, "/exposures", OPS, {"after": "d1"})) \
        == "validation_failed"
    assert error_of(get(state, "/exposures", OPS, {"after": "d1/A1/x"})) \
        == "validation_failed"
    # the cursor is not existence-checked
    assert get(state, "/exposures", OPS, {"after": "zz/zz"})[1]["exposures"] == []
    assert error_of(get(state, "/exposures", OPS,
                        {"deployment_id": "ghost"})) == "not_found"
    assert error_of(get(state, "/exposures", T2,
                        {"deployment_id": "d1"})) == "not_found"


def test_team_sees_only_own_exposures(state):
    open_one(state)   # d1 belongs to t1
    post(state, "/deployments/d2/scans", SCANNER,
         {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}, "s2")
    mine = get(state, "/exposures", T1)[1]["exposures"]
    assert [e["deployment_id"] for e in mine] == ["d1"]
    theirs = get(state, "/exposures", T2)[1]["exposures"]
    assert [e["deployment_id"] for e in theirs] == ["d2"]


# ---- §10 plans -------------------------------------------------------------------------------------

def test_plan_legality_and_maximality(state):
    for version in ("1.0.0", "1.2.0"):
        post(state, "/releases", FEED,
             {"package": "libz", "version": version, "day": 0}, f"r-{version}")
    post(state, "/advisories", FEED,
         {"advisory_id": "A1", "package": "libz",
          "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
          "severity": 75, "likelihood": 100, "day": 0}, "a1")
    post(state, "/deployments/d1/scans", SCANNER,
         {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}, "s1")
    # d1 is windowed on day 0; d2 is not (windows [0, 3] — day 0 is in it, but
    # d2 runs nothing), d3 runs nothing: one closable pair, so slots=5 yields one.
    status, body = post(state, "/plans", OPS, {"day": 0, "slots": 5}, "p1")
    assert status == 201
    assert body["plan"] == {"day": 0, "slots": 5,
                            "upgrades": [{"deployment_id": "d1", "ecosystem": "plain", "package": "libz",
                                          "version": "1.2.0"}]}
    # one plan per day
    assert error_of(post(state, "/plans", OPS, {"day": 0, "slots": 1}, "p2")) \
        == "already_planned"


def test_plan_slots_zero(state):
    open_one(state)
    status, body = post(state, "/plans", OPS, {"day": 0, "slots": 0}, "p0")
    assert status == 201 and body["plan"]["upgrades"] == []


def test_plan_needs_released_newer_version(state):
    post(state, "/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 0},
         "r1")
    post(state, "/advisories", FEED,
         {"advisory_id": "A1", "package": "libz",
          "ranges": [{"introduced": None, "fixed": None}],
          "severity": 50, "likelihood": 10, "day": 0}, "a1")
    post(state, "/deployments/d1/scans", SCANNER,
         {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}, "s1")
    # nothing newer than 1.0.0 is released: no legal upgrade closes the exposure,
    # so the plan stays empty even with slots to spare (rule 4)
    status, body = post(state, "/plans", OPS, {"day": 0, "slots": 3}, "p1")
    assert status == 201 and body["plan"]["upgrades"] == []


def test_plan_windows_gate(state):
    for version in ("1.0.0", "1.2.0"):
        post(state, "/releases", FEED,
             {"package": "libz", "version": version, "day": 0}, f"r-{version}")
    post(state, "/advisories", FEED,
         {"advisory_id": "A1", "package": "libz",
          "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
          "severity": 75, "likelihood": 100, "day": 0}, "a1")
    post(state, "/deployments/d1/scans", SCANNER,
         {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}, "s1")
    # d1's windows are [0]: day 1 is outside them, so nothing may be planned
    status, body = post(state, "/plans", OPS, {"day": 1, "slots": 3}, "p1")
    assert status == 201 and body["plan"]["upgrades"] == []


def test_plan_multiclosure_target(state):
    # two advisories on one package: one upgrade outside both ranges closes both
    for version in ("1.0.0", "1.1.0", "1.2.0", "1.3.0"):
        post(state, "/releases", FEED,
             {"package": "libz", "version": version, "day": 0}, f"r-{version}")
    post(state, "/advisories", FEED,
         {"advisory_id": "A1", "package": "libz",
          "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
          "severity": 50, "likelihood": 10, "day": 0}, "a1")
    post(state, "/advisories", FEED,
         {"advisory_id": "A2", "package": "libz",
          "ranges": [{"introduced": "1.1.0", "fixed": "1.3.0"}],
          "severity": 50, "likelihood": 10, "day": 0}, "a2")
    post(state, "/deployments/d1/scans", SCANNER,
         {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}, "s1")
    status, body = post(state, "/plans", OPS, {"day": 0, "slots": 1}, "p1")
    assert status == 201
    assert body["plan"]["upgrades"] == [{"deployment_id": "d1", "ecosystem": "plain", "package": "libz",
                                         "version": "1.3.0"}]


# ---- §5 tokens -------------------------------------------------------------------------------------

def test_token_rotations(state):
    # the spec's example: team rotation
    status, body = post(state, "/tokens", OPS,
                        {"team_id": "t1", "token": "team-2", "day": 1}, "t1")
    assert status == 200 and body == {"token": {"team_id": "t1", "day": 1}}
    # the old team token is unknown from then on
    assert error_of(get(state, "/deployments/d1", T1)) == "unauthenticated"
    assert get(state, "/deployments/d1", "team-2")[0] == 200
    # role rotation
    assert post(state, "/tokens", OPS,
                {"role": "scanner", "token": "scanner-2", "day": 2}, "t2")[0] == 200
    assert error_of(post(state, "/deployments/d1/scans", SCANNER,
                         {"day": 3, "packages": []}, "s")) == "unauthenticated"
    assert post(state, "/deployments/d1/scans", "scanner-2",
                {"day": 3, "packages": []}, "s3")[0] == 200


def test_token_taken(state):
    assert error_of(post(state, "/tokens", OPS,
                         {"role": "feed", "token": FEED, "day": 0}, "t1")) \
        == "token_taken"
    assert post(state, "/tokens", OPS,
                {"role": "feed", "token": "feed-2", "day": 0}, "t2")[0] == 200
    # a token any caller has held is taken forever, even after rotation out
    assert error_of(post(state, "/tokens", OPS,
                         {"team_id": "t1", "token": "feed-2", "day": 1}, "t3")) \
        == "token_taken"


def test_token_unknown_team_and_selector_shapes(state):
    assert error_of(post(state, "/tokens", OPS,
                         {"team_id": "ghost", "token": "x1", "day": 0}, "t1")) \
        == "not_found"
    # role "team" with team_id names the same rotation
    assert post(state, "/tokens", OPS,
                {"role": "team", "team_id": "t2", "token": "x2", "day": 0}, "t2")[0] \
        == 200
    # boolean selectors
    assert post(state, "/tokens", OPS,
                {"feed": True, "token": "x3", "day": 0}, "t3")[0] == 200
    # two selectors, no selector, unknown role: all 422
    assert error_of(post(state, "/tokens", OPS,
                         {"team_id": "t1", "role": "feed", "token": "x4", "day": 0},
                         "t4")) == "validation_failed"
    assert error_of(post(state, "/tokens", OPS, {"token": "x5", "day": 0}, "t5")) \
        == "validation_failed"
    assert error_of(post(state, "/tokens", OPS,
                         {"role": "admin", "token": "x6", "day": 0}, "t6")) \
        == "validation_failed"
    assert error_of(post(state, "/tokens", OPS,
                         {"team_id": "t1", "token": "", "day": 0}, "t7")) \
        == "validation_failed"


# ---- §11 risk ----------------------------------------------------------------------------------------

def test_summary_weights(state):
    post(state, "/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 0},
         "r1")
    post(state, "/advisories", FEED,
         {"advisory_id": "A1", "package": "libz",
          "ranges": [{"introduced": None, "fixed": None}],
          "severity": 75, "likelihood": 10, "day": 0}, "a1")
    post(state, "/deployments/d1/scans", SCANNER,
         {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}, "s1")
    summary = get(state, "/summary", OPS)[1]
    assert summary == {"day": 0, "open_exposures": 1, "overdue": 0,
                       "exploited_open": 0, "risk": 3 * 75}
    # criticality history: a change to 5 on day 2 raises the weight from day 2
    post(state, "/deployments/d1/changes", OPS, {"day": 2, "criticality": 5}, "c1")
    summary = get(state, "/summary", OPS)[1]
    assert summary["risk"] == 5 * 75 and summary["day"] == 2
    # exploited multiplies by ten
    post(state, "/advisories/A1/exploited", FEED, {"day": 3}, "e1")
    summary = get(state, "/summary", OPS)[1]
    assert summary["exploited_open"] == 1 and summary["risk"] == 5 * 75 * 10
    # overdue multiplies by five: fix_by is 0 + 30 for severity 75
    post(state, "/releases", FEED, {"package": "libq", "version": "1.0.0", "day": 31},
         "r2")
    summary = get(state, "/summary", OPS)[1]
    assert summary["overdue"] == 1 and summary["risk"] == 5 * 75 * 10 * 5


# ---- §4.5 reset ----------------------------------------------------------------------------------------

def test_reset_replaces_everything(state):
    open_one(state)
    post(state, "/plans", OPS, {"day": 0, "slots": 0}, "p1")
    fresh = {
        "teams": [{"team_id": "x1", "token": "xt"}],
        "deployments": [{"deployment_id": "xd", "team_id": "x1", "criticality": 2,
                         "windows": [5]}],
        "feed_token": "xf", "scanner_token": "xs", "ops_token": "xo",
    }
    assert call(state, "POST", "/_test/reset", None, fresh)[0] == 204
    assert state.watermark == 0
    assert state.exposures == {} and state.plans == {} and state.idempotency == {}
    assert get(state, "/deployments/xd", "xo")[0] == 200
    assert get(state, "/deployments/d1", "xo")[0] == 404
    # the old tokens are gone; the reset tokens are held
    assert error_of(get(state, "/deployments/d1", OPS)) == "unauthenticated"


@pytest.mark.parametrize("mutation", [
    lambda body: body["teams"].append({"team_id": "t1", "token": "dup"}),
    lambda body: body["teams"][0].update({"token": ""}),
    lambda body: body["deployments"][0].update(criticality=6),
    lambda body: body["deployments"][0].update(windows=[]),
    lambda body: body["deployments"][0].update(windows=[0, 0]),
    lambda body: body["deployments"][0].update(windows=[8]),
    lambda body: body["deployments"][0].update(team_id="ghost"),
    lambda body: body.update(extra=1),
    lambda body: body["teams"][0].update(extra=1),
    lambda body: body["deployments"][0].update(scans=[]),
    lambda body: body["teams"][0].update({"token": "ops-token"}),
])
def test_reset_rejects_and_changes_nothing(state, mutation):
    open_one(state)
    risk_before = get(state, "/summary", OPS)[1]["risk"]
    body = json.loads(json.dumps(FLEET))
    mutation(body)
    status, _ = call(state, "POST", "/_test/reset", None, body)
    assert status == 422
    assert get(state, "/summary", OPS)[1]["risk"] == risk_before


# ---- §13 export/import ---------------------------------------------------------------------------------

def test_export_import_round_trip(state):
    open_one(state)
    post(state, "/releases", FEED, {"package": "libz", "version": "1.2.0", "day": 1},
         "r2")
    post(state, "/deployments/d1/changes", OPS, {"day": 2, "criticality": 4}, "c1")
    post(state, "/plans", OPS, {"day": 2, "slots": 1}, "p1")
    post(state, "/releases", FEED, {"package": "bad", "version": "1.0.0", "day": 3},
         "r3")  # a later request the key will replay
    document = call(state, "GET", "/_test/export")[1]
    snapshot = {
        "summary": get(state, "/summary", OPS)[1],
        "exposures": get(state, "/exposures", OPS)[1],
        "deployment": get(state, "/deployments/d1", OPS)[1],
    }
    restored = State()
    assert call(restored, "POST", "/_test/import", None, document)[0] == 204
    assert get(restored, "/summary", OPS)[1] == snapshot["summary"]
    assert get(restored, "/exposures", OPS)[1] == snapshot["exposures"]
    assert get(restored, "/deployments/d1", OPS)[1] == snapshot["deployment"]
    # idempotency replays survive the import, and so does the watermark
    assert post(restored, "/releases", FEED,
                {"package": "bad", "version": "1.0.0", "day": 3}, "r3")[0] == 201
    assert error_of(post(restored, "/releases", FEED,
                         {"package": "other", "version": "1.0.0", "day": 1}, "rx")) \
        == "stale_time"
    # the criticality history came across: the weight uses the changed value
    assert get(restored, "/summary", OPS)[1]["risk"] == snapshot["summary"]["risk"]


def test_import_of_a_foreign_document(state):
    assert error_of(call(state, "POST", "/_test/import", None, {"hello": 1})) \
        == "validation_failed"
    document = call(state, "GET", "/_test/export")[1]
    document["checksum"] = "0" * 64
    assert error_of(call(state, "POST", "/_test/import", None, document)) \
        == "validation_failed"
    tampered = json.loads(json.dumps(document))
    tampered["state"]["watermark"] = 999
    assert error_of(call(state, "POST", "/_test/import", None, tampered)) \
        == "validation_failed"
    # nothing changed
    assert get(state, "/summary", OPS)[1]["day"] == 0


# ---- §5 permission matrix -------------------------------------------------------------------------------

def test_permission_matrix(state):
    # feed may not read deployments or plans
    assert error_of(get(state, "/deployments/d1", FEED)) == "forbidden"
    assert error_of(post(state, "/plans", FEED, {"day": 0, "slots": 1}, "p")) \
        == "forbidden"
    # scanner may not publish
    assert error_of(post(state, "/releases", SCANNER,
                         {"package": "libz", "version": "1.0.0", "day": 0}, "r")) \
        == "forbidden"
    # team may not change deployments or see summaries
    assert error_of(post(state, "/deployments/d1/changes", T1,
                         {"day": 0, "criticality": 2}, "c")) == "forbidden"
    assert error_of(get(state, "/summary", T1)) == "forbidden"
    # ops may not publish releases
    assert error_of(post(state, "/releases", OPS,
                         {"package": "libz", "version": "1.0.0", "day": 0}, "r2")) \
        == "forbidden"
    # unknown routes are 404
    assert error_of(get(state, "/nope", OPS)) == "not_found"


# ---- §12.5/§2.3 durability of the idempotency store across a simulated restart ------------------------

def test_idempotency_store_is_part_of_state(state, tmp_path):
    # a fresh process loading the same durable store sees the same records
    from app import persist
    persist.attach(state, str(tmp_path / "durable"))
    # reset after attaching, so the fleet itself is durable too
    assert call(state, "POST", "/_test/reset", None, FLEET)[0] == 204
    # several batches in a row: the journal keeps one line per batch
    post(state, "/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 0},
         "d1")
    post(state, "/advisories", FEED,
         {"advisory_id": "A1", "package": "libz",
          "ranges": [{"introduced": "1.0.0", "fixed": None}],
          "severity": 75, "likelihood": 10, "day": 1}, "d2")
    post(state, "/deployments/d1/scans", SCANNER,
         {"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]}, "d3")
    reopened = State()
    persist.attach(reopened, str(tmp_path / "durable"))
    assert reopened.idempotency == state.idempotency
    assert reopened.watermark == state.watermark
    assert reopened.release_orders == state.release_orders
    assert reopened.teams == state.teams
    assert reopened.advisories.keys() == state.advisories.keys()
    assert reopened.exposures == state.exposures
    # every earlier batch replays its first response
    assert post(reopened, "/releases", FEED,
                {"package": "libz", "version": "1.0.0", "day": 0}, "d1")[0] == 201
    assert post(reopened, "/advisories", FEED,
                {"advisory_id": "A1", "package": "libz",
                 "ranges": [{"introduced": "1.0.0", "fixed": None}],
                 "severity": 75, "likelihood": 10, "day": 1}, "d2")[0] == 201
    # and the watermark survived
    assert reopened.watermark == 2


# ---- §4.6 `known` requires `as_of` ------------------------------------------------

def test_known_without_as_of_is_rejected(state):
    # seed state so watermark > 0
    post(state, "/releases", FEED,
         {"package": "libz", "version": "1.0.0", "day": 6}, "r1")
    post(state, "/advisories", FEED,
         {"advisory_id": "A1", "package": "libz",
          "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
          "severity": 80, "likelihood": 200, "day": 6}, "a1")
    post(state, "/deployments/d2/scans", SCANNER,
         {"day": 6, "packages": [{"package": "libz", "version": "1.0.0"}]},
         "s1")

    # `known` without `as_of` is 422 on both read paths
    assert error_of(get(state, "/exposures", OPS, {"known": 5})) \
        == "validation_failed"
    assert error_of(get(state, "/summary", OPS, {"known": 5})) \
        == "validation_failed"

    # `known` together with `as_of` is fine
    assert get(state, "/exposures", OPS, {"as_of": 3, "known": 5})[0] == 200
    assert get(state, "/summary", OPS, {"as_of": 3, "known": 5})[0] == 200

    # plain reads (no known) are still fine
    assert get(state, "/exposures", OPS)[0] == 200
    assert get(state, "/summary", OPS)[0] == 200
