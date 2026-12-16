"""The Exposure state machine: every request rule of the spec as code.

Transport-agnostic: `dispatch()` takes a parsed request and returns
`(status, json_body)`. The HTTP layer (httpapi) and the benchmark shim both
call it, so in-process simulation and the real service share one brain.

Working state is fast in-memory structures; durability lives in persist.py,
which snapshots this state and journals every mutation before a response is
sent (spec Â§2.3).
"""
from __future__ import annotations

import bisect
import hashlib
import json
import threading

from . import validate as vd
from .planner import compute_plan
from .rules import EXPLOITED_FACTOR, OVERDUE_FACTOR, band_days

ERROR_STATUS = {
    "unauthenticated": 401,
    "forbidden": 403,
    "not_found": 404,
    "validation_failed": 422,
    "stale_time": 409,
    "idempotency_key_reuse": 409,
    "already_released": 409,
    "already_exists": 409,
    "already_exploited": 409,
    "unknown_release": 409,
    "already_planned": 409,
    "token_taken": 409,
}


class Refused(Exception):
    """A domain refusal carrying its status and error code."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = ERROR_STATUS[code]


def error_body(code: str, message: str) -> dict:
    return {"error": {"code": code, "message": message}}


def canonical(value: object) -> str:
    """Canonical JSON for body hashing: key order and whitespace insensitive."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def body_hash(body: object) -> str:
    return hashlib.sha256(canonical(body).encode("utf-8")).hexdigest()


class State:
    """All service state. Mutations happen only under `lock` (a single writer)."""

    def __init__(self):
        self.lock = threading.RLock()
        self.reset_state()

    # ---- state containers ---------------------------------------------------------------

    def reset_state(self):
        self.watermark = 0                       # highest accepted day (spec Â§3)
        self.teams = {}                          # team_id -> {"team_id", "token"}
        self.deployments = {}                    # deployment_id -> record
        self.releases = {}                       # package -> [(version_tuple, text)] asc
        self.release_texts = {}                  # package -> {text}
        self.advisories = {}                     # advisory_id -> record
        self.adv_by_package = {}                 # package -> [advisory_id]
        self.exposures = {}                      # (deployment_id, advisory_id) -> record
        self.exposures_by_dep = {}               # deployment_id -> {advisory_id}
        self.plans = {}                          # day -> plan record
        self.idempotency = {}                    # (scope, key) -> record
        self.tokens_held = set()                 # every token ever held (spec Â§5.4)
        self.caller_tokens = {}                   # scope -> current token
        self.token_owner = {}                    # current token -> scope
        # Materialized read views, invalidated exactly when their inputs
        # change: the sorted exposure key list (membership) and the summary
        # (weights, as of the watermark). Reads at max scale must not re-sort
        # or re-weight the whole fleet per request (spec Â§2 budget).
        self._exp_sorted = None
        self._summary_cache = None

    # ---- lookups --------------------------------------------------------------------------

    def criticality_at(self, deployment_id: str, day: int) -> int:
        """The criticality a deployment has on `day` (spec Â§8.6, Â§11)."""
        record = self.deployments[deployment_id]
        result = record["settings"][0][1]
        for entry_day, crit, _ in record["settings"]:
            if entry_day <= day:
                result = crit
            else:
                break
        return result

    def windows_at(self, deployment_id: str, day: int) -> list:
        record = self.deployments[deployment_id]
        result = record["settings"][0][2]
        for entry_day, _, wins in record["settings"]:
            if entry_day <= day:
                result = wins
            else:
                break
        return result

    def windowed(self, deployment_id: str, day: int) -> bool:
        """Spec Â§3: `day` is in the deployment's windows iff day mod 7 is one of them."""
        return day % 7 in self.windows_at(deployment_id, day)

    def weight(self, deployment_id: str, advisory_id: str, day: int) -> int:
        """An open exposure's weight on `day` (spec Â§11), exact integers only."""
        exposure = self.exposures[(deployment_id, advisory_id)]
        advisory = self.advisories[advisory_id]
        factor = EXPLOITED_FACTOR if (
            advisory["exploited_day"] is not None and advisory["exploited_day"] <= day) else 1
        late = OVERDUE_FACTOR if day > exposure["fix_by"] else 1
        return (self.criticality_at(deployment_id, day) * advisory["severity"]
                * factor * late)

    def inside(self, version_text: str, ranges: list) -> bool:
        """Whether a version lies inside any of a set of parsed ranges (spec Â§3)."""
        at = vd.version_tuple(version_text)
        return any((one["_intro"] is None or at >= one["_intro"])
                   and (one["_fixed"] is None or at < one["_fixed"]) for one in ranges)

    # ---- deployment record ----------------------------------------------------------------

    def deployment_record(self, deployment_id: str) -> dict:
        record = self.deployments[deployment_id]
        running = record["running"] or {}
        return {
            "deployment_id": deployment_id,
            "team_id": record["team_id"],
            "criticality": self.criticality_at(deployment_id, self.watermark),
            "windows": list(self.windows_at(deployment_id, self.watermark)),
            "packages": [{"package": p, "version": v} for p, v in sorted(running.items())],
            "last_scan_day": record["last_scan_day"],
        }

    def advisory_record(self, advisory_id: str) -> dict:
        advisory = self.advisories[advisory_id]
        return {
            "advisory_id": advisory_id,
            "package": advisory["package"],
            "ranges": advisory["ranges_echo"],
            "severity": advisory["severity"],
            "likelihood": advisory["likelihood"],
            "published_day": advisory["published_day"],
            "exploited_day": advisory["exploited_day"],
        }

    def exposure_record(self, deployment_id: str, advisory_id: str) -> dict:
        exposure = self.exposures[(deployment_id, advisory_id)]
        advisory = self.advisories[advisory_id]
        return {
            "deployment_id": deployment_id,
            "advisory_id": advisory_id,
            "package": advisory["package"],
            "version": exposure["version"],
            "opened_day": exposure["opened_day"],
            "fix_by": exposure["fix_by"],
            "exploited": advisory["exploited_day"] is not None,
            "overdue": self.watermark > exposure["fix_by"],
        }

    # ---- exposure maintenance ----------------------------------------------------------------

    def _reassess(self, deployment_id: str, day: int):
        """Re-evaluate one deployment's exposures after its running set changed (spec Â§8.3)."""
        running = self.deployments[deployment_id]["running"] or {}
        held = {}
        for package, version in running.items():
            for advisory_id in self.adv_by_package.get(package, ()):
                advisory = self.advisories[advisory_id]
                if self.inside(version, advisory["ranges"]):
                    held[advisory_id] = version
        opened = self.exposures_by_dep.setdefault(deployment_id, set())
        changed = False
        for advisory_id in list(opened):
            if advisory_id not in held:
                opened.discard(advisory_id)
                del self.exposures[(deployment_id, advisory_id)]
                changed = True
        for advisory_id, version in held.items():
            exposure = self.exposures.get((deployment_id, advisory_id))
            if exposure is None:
                severity = self.advisories[advisory_id]["severity"]
                self.exposures[(deployment_id, advisory_id)] = {
                    "version": version,
                    "opened_day": day,
                    "fix_by": day + band_days(severity),
                }
                opened.add(advisory_id)
                changed = True
            else:
                exposure["version"] = version
        if changed:
            self._exp_sorted = None

    def _open_for_advisory(self, advisory_id: str, day: int):
        """A publication opens exposures retroactively against current scans (spec Â§7.3)."""
        advisory = self.advisories[advisory_id]
        package = advisory["package"]
        opened_any = False
        for deployment_id, record in self.deployments.items():
            running = record["running"] or {}
            version = running.get(package)
            if version is None:
                continue
            if self.inside(version, advisory["ranges"]):
                opened = self.exposures_by_dep.setdefault(deployment_id, set())
                if advisory_id not in opened:
                    self.exposures[(deployment_id, advisory_id)] = {
                        "version": version,
                        "opened_day": day,
                        "fix_by": day + band_days(advisory["severity"]),
                    }
                    opened.add(advisory_id)
                    opened_any = True
        if opened_any:
            self._exp_sorted = None

    # ---- mutation primitives (used by handlers, WAL replay, and import) ----------------------

    def apply_release(self, package: str, version: str, version_tuple: tuple):
        texts = self.release_texts.setdefault(package, set())
        if version not in texts:
            texts.add(version)
            entries = self.releases.setdefault(package, [])
            index = bisect.bisect_left(entries, (version_tuple, ""))
            entries.insert(index, (version_tuple, version))

    def apply_advisory(self, advisory: dict):
        advisory_id = advisory["advisory_id"]
        self.advisories[advisory_id] = advisory
        self.adv_by_package.setdefault(advisory["package"], []).append(advisory_id)

    def apply_exploited(self, advisory_id: str, day: int):
        self.advisories[advisory_id]["exploited_day"] = day

    def apply_scan(self, deployment_id: str, day: int, packages: list):
        record = self.deployments[deployment_id]
        record["running"] = {one["package"]: one["version"] for one in packages}
        record["last_scan_day"] = day
        self._reassess(deployment_id, day)

    def apply_change(self, deployment_id: str, day: int, criticality, windows):
        record = self.deployments[deployment_id]
        last_day, last_crit, last_windows = record["settings"][-1]
        record["settings"].append((
            day,
            last_crit if criticality is None else criticality,
            list(last_windows) if windows is None else list(windows),
        ))

    def apply_rotation(self, scope: str, new_token: str):
        old = self.caller_tokens.get(scope)
        if old is not None:
            self.token_owner.pop(old, None)
        self.caller_tokens[scope] = new_token
        self.token_owner[new_token] = scope
        self.tokens_held.add(new_token)
        if scope.startswith("team:"):
            # the team's record carries its current token; keep it in step
            team = self.teams.get(scope.split(":", 1)[1])
            if team is not None:
                team["token"] = new_token

    def apply_plan(self, day: int, slots: int, upgrades: list):
        self.plans[day] = {"day": day, "slots": slots, "upgrades": upgrades}

    def apply_idem(self, scope: str, idem: str, path: str, digest: str, status: int,
                   body: object):
        self.idempotency[(scope, idem)] = {
            "path": path, "hash": digest, "status": status, "body": body}

    # ---- dispatch ---------------------------------------------------------------------------

    def dispatch(self, method: str, path: str, auth_header, query: dict,
                 raw_body, idem_header) -> tuple:
        """One request in, one (status, json_body) out; the spec's check order."""
        route = _match_route(method, path)
        if route is None:
            return 404, error_body("not_found", f"no route for {method} {path}")
        kind, params = route
        try:
            return self._dispatch(kind, params, auth_header, query, raw_body, idem_header)
        except Refused as refused:
            return refused.status, error_body(refused.code, refused.message)
        except vd.Invalid as invalid:
            return 422, error_body("validation_failed", invalid.message)

    def _dispatch(self, kind, params, auth_header, query, raw_body, idem_header):
        # 1) the token (spec Â§4.4 step 1; Â§4.6: /health and /_test/* need none)
        if kind == "health" or kind.startswith("test_"):
            scope = None
        else:
            scope = self._authenticate(auth_header)
        # 2) what the caller may do (step 2)
        self._authorize(kind, scope)
        # 3) the ids in the path (step 3)
        if kind == "dep_get" or kind == "dep_scan" or kind == "dep_change":
            deployment_id = params["deployment_id"]
            if not vd.ID_RE.fullmatch(deployment_id):
                raise Refused("not_found", f"unknown deployment {deployment_id!r}")
            if deployment_id not in self.deployments:
                raise Refused("not_found", f"unknown deployment {deployment_id!r}")
            if kind == "dep_get" and scope != "ops":
                if self.deployments[deployment_id]["team_id"] != scope.split(":", 1)[1]:
                    raise Refused("not_found", f"unknown deployment {deployment_id!r}")
        elif kind in ("adv_get", "adv_exploited"):
            advisory_id = params["advisory_id"]
            if not vd.ID_RE.fullmatch(advisory_id) or advisory_id not in self.advisories:
                raise Refused("not_found", f"unknown advisory {advisory_id!r}")
        # 4)+5) the body, including repeated keys (steps 4-5)
        body = None
        if kind in KEYED_MUTATIONS:
            body = self._parse_and_validate(kind, params, raw_body)
            self._check_idempotency_header(idem_header)
            # 6) idempotency replay (step 6) â€” under the lock so a concurrent twin replays
            with self.lock:
                return self._keyed_mutation(kind, params, scope, body, idem_header)
        if kind in ("exposures",):
            return self._read_exposures(scope, query)
        if kind == "summary":
            with self.lock:
                return 200, self._summary()
        if kind == "dep_get":
            with self.lock:
                return 200, {"deployment": self.deployment_record(params["deployment_id"])}
        if kind == "adv_get":
            with self.lock:
                return 200, {"advisory": self.advisory_record(params["advisory_id"])}
        if kind == "health":
            return 200, {"status": "ok"}
        return self._test_endpoint(kind, params, raw_body)

    def _authenticate(self, auth_header) -> str:
        if not isinstance(auth_header, str) or not auth_header.startswith("Bearer "):
            raise Refused("unauthenticated", "missing bearer token")
        presented = auth_header[7:].strip()
        if not presented:
            raise Refused("unauthenticated", "missing bearer token")
        with self.lock:
            scope = self.token_owner.get(presented)
        if scope is None:
            raise Refused("unauthenticated", "unknown token")
        return scope

    def _authorize(self, kind, scope):
        if scope is None:
            return
        feed_only = ("release", "advise", "adv_exploited")
        scanner_only = ("dep_scan",)
        ops_only = ("plan", "token", "dep_change", "adv_get", "summary")
        team_read = ("dep_get", "exposures")
        if kind in feed_only and scope != "feed":
            raise Refused("forbidden", "this caller may not make this call")
        if kind in scanner_only and scope != "scanner":
            raise Refused("forbidden", "this caller may not make this call")
        if kind in ops_only and scope != "ops":
            raise Refused("forbidden", "this caller may not make this call")
        if kind in team_read and scope not in ("ops",) and not scope.startswith("team:"):
            raise Refused("forbidden", "this caller may not make this call")

    def _parse_and_validate(self, kind, params, raw_body):
        """Parse the raw body and validate it against the endpoint's schema."""
        if raw_body is None:
            raise vd.Invalid("a body is required")
        body = vd.parse_body(raw_body)
        if kind == "release":
            vd.check_object(body, {"package", "version", "day"},
                            {"package", "version", "day"})
            vd.as_package(body["package"])
            vd.version_tuple(body["version"])
            vd.as_day(body["day"])
            return body
        if kind == "advise":
            vd.check_object(body, {"advisory_id", "package", "ranges", "severity",
                                   "likelihood", "day"},
                            {"advisory_id", "package", "ranges", "severity",
                             "likelihood", "day"})
            vd.as_id(body["advisory_id"], "advisory_id")
            vd.as_package(body["package"])
            body["_ranges"] = vd.as_ranges(body["ranges"])
            vd.as_int(body["severity"], "severity", low=0, high=100)
            vd.as_int(body["likelihood"], "likelihood", low=0, high=1000)
            vd.as_day(body["day"])
            return body
        if kind == "adv_exploited":
            vd.check_object(body, {"day"}, {"day"})
            vd.as_day(body["day"])
            return body
        if kind == "dep_scan":
            vd.check_object(body, {"day", "packages"}, {"day", "packages"})
            vd.as_day(body["day"])
            packages = body["packages"]
            if not isinstance(packages, list):
                raise vd.Invalid("packages must be a list")
            seen = set()
            for index, one in enumerate(packages):
                vd.check_object(one, {"package", "version"}, {"package", "version"},
                                f"packages[{index}]")
                name = vd.as_package(one["package"], f"packages[{index}].package")
                vd.version_tuple(one["version"], f"packages[{index}].version")
                if name in seen:
                    raise vd.Invalid(f"package {name!r} listed twice")
                seen.add(name)
            return body
        if kind == "dep_change":
            vd.check_object(body, {"day", "criticality", "windows"}, {"day"})
            vd.as_day(body["day"])
            has_criticality = "criticality" in body
            has_windows = "windows" in body
            if not has_criticality and not has_windows:
                raise vd.Invalid("a change needs criticality and/or windows")
            if has_criticality:
                vd.as_criticality(body["criticality"])
            if has_windows:
                vd.as_windows(body["windows"])
            return body
        if kind == "token":
            return self._validate_token_body(body)
        if kind == "plan":
            vd.check_object(body, {"day", "slots"}, {"day", "slots"})
            vd.as_day(body["day"])
            vd.as_int(body["slots"], "slots", low=0, high=1000)
            return body
        raise vd.Invalid(f"unsupported mutation {kind}")

    def _validate_token_body(self, body) -> dict:
        """The POST /tokens body (spec Â§5.4).

        The harness (world_1 and the stage-1 sample) is the tie-breaker for the
        spec's loose selector wording: a role rotation names `role`
        ("feed"/"scanner", or "team" together with `team_id`); a team rotation
        names `team_id` alone. The boolean `feed`/`scanner` forms the spec prose
        mentions are also accepted. Exactly one selector; anything else is 422.
        """
        vd.check_object(body, {"team_id", "role", "feed", "scanner", "token", "day"},
                        {"token", "day"})
        presented = vd.as_nonempty_str(body["token"], "token")
        vd.as_day(body["day"])
        selectors = []
        if "role" in body:
            role = body["role"]
            if not isinstance(role, str) or role not in ("feed", "scanner", "team"):
                raise vd.Invalid("role must be feed, scanner or team")
            selectors.append(("role", role))
        if body.get("feed", False) is True:
            selectors.append(("feed", True))
        elif "feed" in body:
            raise vd.Invalid("feed must be true to name the feed")
        if body.get("scanner", False) is True:
            selectors.append(("scanner", True))
        elif "scanner" in body:
            raise vd.Invalid("scanner must be true to name the scanner")
        role_value = dict(selectors).get("role")
        if "team_id" in body:
            if role_value == "team":
                vd.as_id(body["team_id"], "team_id")
            else:
                vd.as_id(body["team_id"], "team_id")
                selectors.append(("team", body["team_id"]))
        if len(selectors) != 1:
            raise vd.Invalid("the body must name exactly one of role, feed or scanner "
                             "(or team_id)")
        name, value = selectors[0]
        if name == "role":
            if value == "team":
                if "team_id" not in body:
                    raise vd.Invalid("role team needs team_id")
                body["_scope"] = f"team:{body['team_id']}"
            else:
                body["_scope"] = value
        elif name == "team":
            body["_scope"] = f"team:{value}"
        else:   # the boolean feed/scanner selectors name their caller by name
            body["_scope"] = name
        body["_token"] = presented
        return body

    def _check_idempotency_header(self, idem_header):
        if idem_header is None:
            raise vd.Invalid("Idempotency-Key is required")
        vd.as_idempotency_key(idem_header)

    # ---- keyed mutations: replay, stale, state, durable response -------------------------------

    def _keyed_mutation(self, kind, params, scope, body, idem_header):
        """Replay check, stale check, state checks, apply, durable record; one lock hold."""
        path = _canonical_path(kind, params)
        digest = body_hash(_strip_private(body))
        record = self.idempotency.get((scope, idem_header))
        if record is not None:
            if record["path"] != path or record["hash"] != digest:
                raise Refused("idempotency_key_reuse",
                              "this key was used for a different request")
            return record["status"], record["body"]
        day = body["day"]
        if day < self.watermark:
            # 7) stale_time (step 7): a repeat was recognised before this, so a retry of
            # an earlier request still returns its response even though its day is stale.
            # The refusal's own record is durable too, so its repeat replays it.
            response = error_body("stale_time",
                                  "the day is older than the highest accepted day")
            return self._finish_keyed(scope, idem_header, path, digest, 409, response, [])
        try:
            # 8) the state the request needs (step 8), then apply it.
            status, response, events = self._run_mutation(kind, params, scope, body)
        except Refused as refused:
            # A refusal changes nothing, but its response is stored so a repeat replays it.
            response = error_body(refused.code, refused.message)
            return self._finish_keyed(scope, idem_header, path, digest,
                                      refused.status, response, [])
        return self._finish_keyed(scope, idem_header, path, digest, status, response,
                                  events)

    def _finish_keyed(self, scope, idem, path, digest, status, response, events):
        """Store the response for replay and make it (with the mutation) durable."""
        if 200 <= status < 300:
            # an accepted mutation can move the watermark, weights or flags:
            # the summary view is stale from here on
            self._summary_cache = None
        self._record_idem(scope, idem, path, digest, status, response)
        journal = list(events)
        journal.append(("idem", {"scope": scope, "key": idem, "path": path,
                                 "hash": digest, "status": status, "body": response}))
        self._journal(journal)
        return status, response

    def _run_mutation(self, kind, params, scope, body):
        """Apply one mutation; returns (status, response, journal events).

        Every success branch raises the watermark to its day before answering, so a
        response's own record reflects the day it just accepted (spec Â§3, Â§12)."""
        events = []
        if kind == "release":
            package, version = body["package"], body["version"]
            if version in self.release_texts.get(package, ()):
                raise Refused("already_released",
                              f"{package} {version} is already released")
            self.apply_release(package, version, vd.version_tuple(version))
            self.watermark = max(self.watermark, body["day"])
            events.append(("release", {"package": package, "version": version,
                                       "day": body["day"]}))
            return 201, {"release": {"package": package, "version": version,
                                     "day": body["day"]}}, events
        if kind == "advise":
            advisory_id = body["advisory_id"]
            if advisory_id in self.advisories:
                raise Refused("already_exists", f"advisory {advisory_id} exists")
            advisory = {
                "advisory_id": advisory_id,
                "package": body["package"],
                "ranges": [{ "introduced": one["introduced"], "fixed": one["fixed"],
                             "_intro": one["_intro"], "_fixed": one["_fixed"]}
                           for one in body["_ranges"]],
                "ranges_echo": body["ranges"],
                "severity": body["severity"],
                "likelihood": body["likelihood"],
                "published_day": body["day"],
                "exploited_day": None,
            }
            self.apply_advisory(advisory)
            self._open_for_advisory(advisory_id, body["day"])
            self.watermark = max(self.watermark, body["day"])
            events.append(("advise", {"advisory": _advisory_wire(advisory),
                                      "day": body["day"]}))
            return 201, {"advisory": self.advisory_record(advisory_id)}, events
        if kind == "adv_exploited":
            advisory_id = params["advisory_id"]
            advisory = self.advisories[advisory_id]
            if advisory["exploited_day"] is not None:
                raise Refused("already_exploited",
                              f"advisory {advisory_id} is already flagged")
            self.apply_exploited(advisory_id, body["day"])
            self.watermark = max(self.watermark, body["day"])
            events.append(("exploited", {"advisory_id": advisory_id,
                                         "day": body["day"]}))
            return 200, {"advisory": self.advisory_record(advisory_id)}, events
        if kind == "dep_scan":
            deployment_id = params["deployment_id"]
            for one in body["packages"]:
                if one["version"] not in self.release_texts.get(one["package"], ()):
                    raise Refused("unknown_release",
                                  f"{one['package']} {one['version']} has no release")
            self.apply_scan(deployment_id, body["day"], body["packages"])
            self.watermark = max(self.watermark, body["day"])
            events.append(("scan", {"deployment_id": deployment_id, "day": body["day"],
                                    "packages": body["packages"]}))
            return 200, {"deployment": self.deployment_record(deployment_id)}, events
        if kind == "dep_change":
            deployment_id = params["deployment_id"]
            self.apply_change(deployment_id, body["day"], body.get("criticality"),
                              body.get("windows"))
            self.watermark = max(self.watermark, body["day"])
            events.append(("change", {"deployment_id": deployment_id, "day": body["day"],
                                      "criticality": body.get("criticality"),
                                      "windows": body.get("windows")}))
            return 200, {"deployment": self.deployment_record(deployment_id)}, events
        if kind == "token":
            target = body["_scope"]
            if target.startswith("team:"):
                team_id = target.split(":", 1)[1]
                if team_id not in self.teams:
                    raise Refused("not_found", f"unknown team {team_id}")
            presented = body["_token"]
            if presented in self.tokens_held:
                raise Refused("token_taken", "a caller holds or has held this token")
            self.apply_rotation(target, presented)
            self.watermark = max(self.watermark, body["day"])
            events.append(("rotate", {"scope": target, "token": presented,
                                      "day": body["day"]}))
            echo = ({"team_id": target.split(":", 1)[1]} if target.startswith("team:")
                    else {"role": target})
            echo["day"] = body["day"]
            return 200, {"token": echo}, events
        if kind == "plan":
            day, slots = body["day"], body["slots"]
            if day in self.plans:
                raise Refused("already_planned", f"a plan for day {day} exists")
            upgrades = compute_plan(self, day, slots)
            self.apply_plan(day, slots, upgrades)
            self.watermark = max(self.watermark, day)
            events.append(("plan", {"day": day, "slots": slots, "upgrades": upgrades}))
            return 201, {"plan": {"day": day, "slots": slots, "upgrades": upgrades}}, events
        raise Refused("not_found", f"unknown mutation {kind}")

    def _record_idem(self, scope, idem, path, digest, status, response):
        self.idempotency[(scope, idem)] = {
            "path": path, "hash": digest, "status": status, "body": response}

    def _journal(self, events):
        """Hand the mutation events to the durable store; called under the lock."""
        hook = getattr(self, "journal_hook", None)
        if hook is not None:
            hook(events)

    # ---- reads ------------------------------------------------------------------------------

    def _read_exposures(self, scope, query):
        with self.lock:
            deployment_filter = None
            if "deployment_id" in query:
                raw = query["deployment_id"]
                if not isinstance(raw, str) or not vd.ID_RE.fullmatch(raw):
                    raise vd.Invalid("deployment_id is not a valid id")
                if raw not in self.deployments:
                    raise Refused("not_found", f"unknown deployment {raw}")
                if scope != "ops" and self.deployments[raw]["team_id"] != \
                        scope.split(":", 1)[1]:
                    raise Refused("not_found", f"unknown deployment {raw}")
                deployment_filter = raw
            limit = 100
            if "limit" in query:
                limit = vd.as_query_int(query["limit"], "limit", 1, 500)
            cursor = None
            if "after" in query:
                cursor = vd.as_cursor(query["after"])
            if self._exp_sorted is None:
                self._exp_sorted = sorted(self.exposures)
            rows = []
            for (deployment_id, advisory_id) in self._exp_sorted:
                if deployment_filter is not None and deployment_id != deployment_filter:
                    continue
                if scope != "ops":
                    team_id = self.deployments[deployment_id]["team_id"]
                    if team_id != scope.split(":", 1)[1]:
                        continue
                rows.append((deployment_id, advisory_id))
            if cursor is not None:
                rows = [row for row in rows if row > cursor]
            page = rows[:limit]
            return 200, {
                "exposures": [self.exposure_record(d, a) for d, a in page],
                "has_more": len(rows) > limit,
            }

    def _summary(self):
        if self._summary_cache is not None:
            return self._summary_cache
        day = self.watermark
        open_count = 0
        overdue = 0
        exploited_open = 0
        risk = 0
        for (deployment_id, advisory_id), exposure in self.exposures.items():
            advisory = self.advisories[advisory_id]
            factor = EXPLOITED_FACTOR if (
                advisory["exploited_day"] is not None
                and advisory["exploited_day"] <= day) else 1
            late = OVERDUE_FACTOR if day > exposure["fix_by"] else 1
            risk += (self.criticality_at(deployment_id, day) * advisory["severity"]
                     * factor * late)
            open_count += 1
            if day > exposure["fix_by"]:
                overdue += 1
            if advisory["exploited_day"] is not None:
                exploited_open += 1
        self._summary_cache = {"day": day, "open_exposures": open_count,
                               "overdue": overdue, "exploited_open": exploited_open,
                               "risk": risk}
        return self._summary_cache

    # ---- /_test endpoints --------------------------------------------------------------------

    def _test_endpoint(self, kind, params, raw_body):
        from . import persist
        if kind == "test_export":
            with self.lock:
                return 200, persist.export_document(self)
        if kind == "test_reset":
            if raw_body is None:
                raise vd.Invalid("a body is required")
            body = vd.parse_body(raw_body)
            new_state = validate_reset_body(body)
            with self.lock:
                self._swap(new_state)
            return 204, None
        if kind == "test_import":
            if raw_body is None:
                raise vd.Invalid("a body is required")
            body = vd.parse_body(raw_body)
            new_state = persist.validate_import_document(body)
            with self.lock:
                self._swap(new_state)
            return 204, None
        raise Refused("not_found", "unknown test endpoint")

    def _swap(self, new_state: "State"):
        """Atomically replace all state (reset/import), then journal a fresh snapshot."""
        from .persist import snapshot_and_truncate
        for name in ("watermark", "teams", "deployments", "releases", "release_texts",
                     "advisories", "adv_by_package", "exposures", "exposures_by_dep",
                     "plans", "idempotency", "tokens_held", "caller_tokens", "token_owner",
                     "_exp_sorted", "_summary_cache"):
            setattr(self, name, getattr(new_state, name))
        snapshot_and_truncate(self)


KEYED_MUTATIONS = {"release", "advise", "adv_exploited", "dep_scan", "dep_change",
                   "token", "plan"}


def _strip_private(body: dict) -> dict:
    """The request body as sent, without internal parsed fields."""
    return {name: value for name, value in body.items() if not name.startswith("_")}


def _canonical_path(kind: str, params: dict) -> str:
    if kind == "release":
        return "/releases"
    if kind == "advise":
        return "/advisories"
    if kind == "adv_exploited":
        return f"/advisories/{params['advisory_id']}/exploited"
    if kind == "dep_scan":
        return f"/deployments/{params['deployment_id']}/scans"
    if kind == "dep_change":
        return f"/deployments/{params['deployment_id']}/changes"
    if kind == "token":
        return "/tokens"
    if kind == "plan":
        return "/plans"
    return f"/{kind}"


def _advisory_wire(advisory: dict) -> dict:
    """The advisory as journaled: parsed ranges plus the echo."""
    return {
        "advisory_id": advisory["advisory_id"],
        "package": advisory["package"],
        "ranges": [{"introduced": one["introduced"], "fixed": one["fixed"],
                    "_intro": one["_intro"], "_fixed": one["_fixed"]}
                   for one in advisory["ranges"]],
        "ranges_echo": advisory["ranges_echo"],
        "severity": advisory["severity"],
        "likelihood": advisory["likelihood"],
        "published_day": advisory["published_day"],
        "exploited_day": advisory["exploited_day"],
    }


ROUTES = [
    ("GET", "/health", "health", {}),
    ("POST", "/_test/reset", "test", {"test": "test_reset"}),
    ("GET", "/_test/export", "test", {"test": "test_export"}),
    ("POST", "/_test/import", "test", {"test": "test_import"}),
    ("POST", "/releases", "release", {}),
    ("POST", "/advisories", "advise", {}),
    ("POST", "/advisories/{advisory_id}/exploited", "adv_exploited", {}),
    ("GET", "/advisories/{advisory_id}", "adv_get", {}),
    ("POST", "/deployments/{deployment_id}/scans", "dep_scan", {}),
    ("POST", "/deployments/{deployment_id}/changes", "dep_change", {}),
    ("GET", "/deployments/{deployment_id}", "dep_get", {}),
    ("GET", "/exposures", "exposures", {}),
    ("POST", "/tokens", "token", {}),
    ("POST", "/plans", "plan", {}),
    ("GET", "/summary", "summary", {}),
]


def _match_route(method: str, path: str):
    """Match method+path to a handler; returns (kind, params) or None."""
    if not path.startswith("/"):
        return None
    segments = path.split("/")[1:]
    for route_method, template, kind, extra in ROUTES:
        if route_method != method:
            continue
        route_segments = template.split("/")[1:]
        if len(route_segments) != len(segments):
            continue
        params = dict(extra)
        ok = True
        for pattern, actual in zip(route_segments, segments):
            if pattern.startswith("{"):
                name = pattern[1:-1]
                if not actual:
                    ok = False
                    break
                params[name] = actual
            elif pattern != actual:
                ok = False
                break
        if ok:
            if "test" in extra:
                return extra["test"], params
            return kind, params
    return None


# ---- reset body validation ------------------------------------------------------------------

def validate_reset_body(body) -> "State":
    """Validate a POST /_test/reset body fully, then build the fresh state (spec Â§4.5)."""
    vd.check_object(body, {"teams", "deployments", "feed_token", "scanner_token",
                           "ops_token"},
                    {"teams", "deployments", "feed_token", "scanner_token", "ops_token"})
    teams_row = body["teams"]
    if not isinstance(teams_row, list):
        raise vd.Invalid("teams must be a list")
    state = State.__new__(State)
    state.lock = threading.RLock()
    state.reset_state()
    seen_tokens = set()
    for index, one in enumerate(teams_row):
        vd.check_object(one, {"team_id", "token"}, {"team_id", "token"}, f"teams[{index}]")
        team_id = vd.as_id(one["team_id"], f"teams[{index}].team_id")
        presented = vd.as_nonempty_str(one["token"], f"teams[{index}].token")
        if team_id in state.teams:
            raise vd.Invalid(f"teams[{index}]: duplicate team_id")
        if presented in seen_tokens:
            raise vd.Invalid(f"teams[{index}]: duplicate token")
        seen_tokens.add(presented)
        state.teams[team_id] = {"team_id": team_id, "token": presented}
        state.caller_tokens[f"team:{team_id}"] = presented
        state.token_owner[presented] = f"team:{team_id}"
        state.tokens_held.add(presented)
    deployments_row = body["deployments"]
    if not isinstance(deployments_row, list):
        raise vd.Invalid("deployments must be a list")
    for index, one in enumerate(deployments_row):
        vd.check_object(one, {"deployment_id", "team_id", "criticality", "windows"},
                        {"deployment_id", "team_id", "criticality", "windows"},
                        f"deployments[{index}]")
        deployment_id = vd.as_id(one["deployment_id"], f"deployments[{index}].deployment_id")
        team_id = vd.as_id(one["team_id"], f"deployments[{index}].team_id")
        if deployment_id in state.deployments:
            raise vd.Invalid(f"deployments[{index}]: duplicate deployment_id")
        if team_id not in state.teams:
            raise vd.Invalid(f"deployments[{index}]: team_id is not a listed team")
        criticality = vd.as_criticality(one["criticality"])
        windows = vd.as_windows(one["windows"])
        state.deployments[deployment_id] = {
            "deployment_id": deployment_id,
            "team_id": team_id,
            "settings": [(0, criticality, list(windows))],
            "running": None,
            "last_scan_day": None,
        }
    for field in ("feed_token", "scanner_token", "ops_token"):
        presented = vd.as_nonempty_str(body[field], field)
        if presented in seen_tokens:
            raise vd.Invalid(f"{field}: duplicate token")
        seen_tokens.add(presented)
        state.caller_tokens[field.removesuffix("_token")] = presented
        state.token_owner[presented] = field.removesuffix("_token")
        state.tokens_held.add(presented)
    return state
