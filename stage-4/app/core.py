"""The Exposure state machine: every request rule of stages 1 and 2 as code.

Working state is fast, indexed in-memory Python data structures protected by
one ``RLock``.  Durability lives in ``persist.py``: every acknowledged
mutation is journalled before its response is sent.  Package identity is
always ``(ecosystem, package)``.
"""
from __future__ import annotations

import bisect
import hashlib
import json
import threading

from . import validate as vd
from . import versions as vv
from .planner import compute_plan
from .rules import EXPLOITED_FACTOR, OVERDUE_FACTOR, band_days

MAX_EXPOSURE_CACHE_ENTRIES = 256

# Spec stage 4: a scan may lag up to 14 days behind the highest accepted day.
LATE = 14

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
    "already_yanked": 409,
    "already_planned": 409,
    "token_taken": 409,
    "withdrawn": 409,
    "before_publication": 409,
    "not_exposed": 409,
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
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def body_hash(body: object) -> str:
    return hashlib.sha256(canonical(body).encode("utf-8")).hexdigest()


def _package_sort_key(item: tuple) -> tuple:
    ecosystem, package = item
    return (ecosystem, package)


def find_release(state: "State", ecosystem: str, package: str,
                 version: str) -> tuple | None:
    """The stored release naming the same version, or ``None``."""
    wanted = vv.order(ecosystem, version)
    for stored_order, stored_text in state.releases.get((ecosystem, package), ()):
        if stored_order == wanted:
            return stored_order, stored_text
    return None


def release_exists(state: "State", ecosystem: str, package: str, version: str) -> bool:
    return find_release(state, ecosystem, package, version) is not None


class State:
    """All service state. Mutations happen only under :attr:`lock`."""

    def __init__(self):
        self.lock = threading.RLock()
        self.reset_state()

    def reset_state(self):
        self.watermark = 0
        self.teams = {}
        self.deployments = {}
        # (ecosystem, package) -> [(comparable order, text as released), ...]
        self.releases = {}
        self.release_texts = {}
        # (ecosystem, package, order) -> [{"package", "range": {...}}, ...]
        self.release_requires = {}
        # day -> snapshot of end-of-day state for as_of reads
        self._day_snapshots = {}
        # as_of reads must be at least this day (set by stage-1/stage-2 import)
        self._as_of_floor = 0
        self.advisories = {}
        self.adv_by_package = {}
        self.exposures = {}
        self.exposures_by_dep = {}
        self.plans = {}
        self.idempotency = {}
        self.tokens_held = set()
        self.caller_tokens = {}
        self.token_owner = {}
        self.sequence = 0
        # Yanked releases are stored by the text of the release as released.
        self.yanked = {}
        # deployment_id -> [{"from", "until", "day"}, ...]
        self.freezes = {}
        # deployment_id -> [(day, seq, running_dict), ...] every scan, moment-ordered
        self.scans = {}
        # advisory_id -> [(day, seq, ranges, severity), ...] every amendment, moment-ordered
        self.adv_revisions = {}
        # advisory_id -> [(day, seq, exploited_day), ...] every exploit flag, moment-ordered
        self.adv_exploits = {}
        # advisory_id -> (day, seq) of its withdrawal, or absent
        self.adv_withdrawn = {}
        # (deployment_id, advisory_id) -> [{"from", "until", "day"}, ...]
        self.acceptances = {}
        self._exp_sorted = None
        self._summary_cache = None
        self._exposure_query_cache = {}

    @property
    def release_orders(self) -> dict:
        """Released versions indexed by package and ecosystem order key.

        The public API keeps the release spelling; this view is convenient for
        state inspection and backwards-compatible Stage-1 diagnostics.
        """
        return {package: {order_key: text for order_key, text in entries}
                for package, entries in self.releases.items()}

    # ---- lookups ---------------------------------------------------------------------------

    def criticality_at(self, deployment_id: str, day: int) -> int:
        record = self.deployments[deployment_id]
        result = record["settings"][0][1]
        for entry_day, criticality, _ in record["settings"]:
            if entry_day <= day:
                result = criticality
            else:
                break
        return result

    def windows_at(self, deployment_id: str, day: int) -> list:
        record = self.deployments[deployment_id]
        result = record["settings"][0][2]
        for entry_day, _, windows in record["settings"]:
            if entry_day <= day:
                result = windows
            else:
                break
        return result

    def windowed(self, deployment_id: str, day: int) -> bool:
        return day % 7 in self.windows_at(deployment_id, day)

    def frozen(self, deployment_id: str, day: int) -> bool:
        return any(one["from"] <= day <= one["until"]
                   for one in self.freezes.get(deployment_id, ()))

    def _accepted_until(self, deployment_id: str, advisory_id: str, day: int) -> int | None:
        """The highest `until` among acceptances covering `day`, or None."""
        best = None
        for acc in self.acceptances.get((deployment_id, advisory_id), ()):
            if acc["from"] <= day <= acc["until"]:
                if best is None or acc["until"] > best:
                    best = acc["until"]
        return best

    def _severity_on(self, advisory_id: str, day: int) -> int:
        """An advisory's severity at the end of `day` (last amendment up to that day)."""
        advisory = self.advisories[advisory_id]
        best = advisory["severity"]
        for day_seq, _seq, _ranges, severity in self.adv_revisions.get(advisory_id, ()):
            if day_seq <= day:
                best = severity
            else:
                break
        return best

    def _exploited_on(self, advisory_id: str, day: int | None) -> int | None:
        """An advisory's exploited_day at the end of `day` (last exploit flag
        reported up to that day). None when the flag had not been reported yet.
        When `day` is None (no knowledge cutoff), returns the since value if any
        exploit flag exists, ignoring when it was reported."""
        for rep_day, _seq, exploited_day in self.adv_exploits.get(advisory_id, ()):
            if day is None or rep_day <= day:
                return exploited_day
        return None

    def _fix_by_at(self, deployment_id: str, advisory_id: str, day: int) -> int:
        """Rule 5 restated: opened_day + days(§9) for severity read at `day`."""
        exposure = self.exposures[(deployment_id, advisory_id)]
        return exposure["opened_day"] + band_days(self._severity_on(advisory_id, day))

    def weight(self, deployment_id: str, advisory_id: str, day: int) -> int:
        exposure = self.exposures[(deployment_id, advisory_id)]
        advisory = self.advisories[advisory_id]
        if self._accepted_until(deployment_id, advisory_id, day) is not None:
            return 0
        factor = EXPLOITED_FACTOR if (
            advisory["exploited_day"] is not None and advisory["exploited_day"] <= day) else 1
        late = OVERDUE_FACTOR if day > self._fix_by_at(deployment_id, advisory_id, day) else 1
        return (self.criticality_at(deployment_id, day) * advisory["severity"]
                * factor * late)

    def inside(self, ecosystem: str, version_text: str, ranges: list) -> bool:
        return vv.inside(ecosystem, version_text, ranges)

    # ---- record serialisation ----------------------------------------------------------------

    def deployment_record(self, deployment_id: str, day: int | None = None) -> dict:
        if day is None:
            day = self.watermark
        record = self.deployments[deployment_id]
        if day == self.watermark:
            running = record["running"] or {}
            last_scan_day = record["last_scan_day"]
        else:
            material = self._as_of_material(day)
            deployments = material[1]
            rec = deployments[deployment_id]
            running = rec["running"]
            last_scan_day = rec["last_scan_day"]
        packages = []
        for (ecosystem, package), version in sorted(
                running.items(), key=lambda item: _package_sort_key(item[0])):
            packages.append({"ecosystem": ecosystem, "package": package, "version": version})
        return {
            "deployment_id": deployment_id,
            "team_id": record["team_id"],
            "criticality": self.criticality_at(deployment_id, day),
            "windows": list(self.windows_at(deployment_id, day)),
            "packages": packages,
            "last_scan_day": last_scan_day,
        }

    def advisory_record(self, advisory_id: str) -> dict:
        advisory = self.advisories[advisory_id]
        return {
            "advisory_id": advisory_id,
            "ecosystem": advisory["ecosystem"],
            "package": advisory["package"],
            "ranges": advisory["ranges_echo"],
            "severity": advisory["severity"],
            "likelihood": advisory["likelihood"],
            "published_day": advisory["published_day"],
            "exploited_day": advisory["exploited_day"],
            "amended_day": advisory.get("amended_day"),
            "withdrawn_day": advisory.get("withdrawn_day"),
        }

    def exposure_record(self, deployment_id: str, advisory_id: str,
                        day: int | None = None) -> dict:
        if day is None:
            day = self.watermark
        return self._exposure_record_at(deployment_id, advisory_id, day, None)

    def _exposure_record_at(self, deployment_id: str, advisory_id: str, day: int,
                            material) -> dict:
        advisory = self.advisories[advisory_id]
        if material is None:
            exposure = self.exposures[(deployment_id, advisory_id)]
            running = self.deployments[deployment_id]["running"] or {}
            exploited_day = advisory["exploited_day"]
        else:
            exposures, deployments, adv_exploited = material
            exposure = exposures[(deployment_id, advisory_id)]
            running = deployments[deployment_id]["running"]
            exploited_day = adv_exploited[advisory_id]
        via = self._via_for(running).get(
            (advisory["ecosystem"], advisory["package"]), [])
        # Rule 5: fix-by follows the advisory's severity at `day`, anchored on
        # the exposure's opened day (from the live or materialised record).
        fix_by = exposure["opened_day"] + band_days(self._severity_on(advisory_id, day))
        accepted_until = self._accepted_until(deployment_id, advisory_id, day)
        return {
            "deployment_id": deployment_id,
            "advisory_id": advisory_id,
            "ecosystem": advisory["ecosystem"],
            "package": advisory["package"],
            "version": exposure["version"],
            "opened_day": exposure["opened_day"],
            "fix_by": fix_by,
            "via": via,
            "exploited": exploited_day is not None and exploited_day <= day,
            "overdue": accepted_until is None and day > fix_by,
            "accepted_until": accepted_until,
        }

    # ---- exposure maintenance -----------------------------------------------------------------

    def _reassess(self, deployment_id: str, day: int):
        """Re-evaluate one deployment's exposures after its running set changed."""
        running = self.deployments[deployment_id]["running"] or {}
        held = {}
        for (ecosystem, package), version in running.items():
            for advisory_id in self.adv_by_package.get((ecosystem, package), ()):
                if advisory_id in self.adv_withdrawn:
                    # A withdrawal removes coverage from the withdrawal day onward,
                    # so a withdrawn advisory is never (re-)exposed, even when a
                    # later scan still reports the vulnerable version.
                    continue
                advisory = self.advisories[advisory_id]
                if self.inside(ecosystem, version, advisory["ranges"]):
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
        """Publication opens exposures retroactively against current scans."""
        advisory = self.advisories[advisory_id]
        key = (advisory["ecosystem"], advisory["package"])
        opened_any = False
        for deployment_id, record in self.deployments.items():
            running = record["running"] or {}
            version = running.get(key)
            if version is None:
                continue
            if self.inside(key[0], version, advisory["ranges"]):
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

    # ---- mutation primitives ------------------------------------------------------------------

    # ---- moment-based coverage ------------------------------------------------------------------

    def _coverage_at(self, advisory_id: str, day: int, seq: int) -> tuple | None:
        """The (ranges, severity) of an advisory at moment (day, seq), or None if withdrawn."""
        if advisory_id in self.adv_withdrawn and self.adv_withdrawn[advisory_id] <= (day, seq):
            return None
        known = [r for r in self.adv_revisions.get(advisory_id, ())
                 if r[:2] <= (day, seq)]
        if not known:
            return None
        return known[-1][2], known[-1][3]

    def _recompute_deployment_exposures(self, deployment_id: str):
        """Rebuild one deployment's exposures from all its scans, moment by moment."""
        scans = sorted(self.scans.get(deployment_id, ()))
        if not scans:
            for adv_id in list(self.exposures_by_dep.get(deployment_id, set())):
                del self.exposures[(deployment_id, adv_id)]
            self.exposures_by_dep.pop(deployment_id, None)
            self._exp_sorted = None
            return

        # Relevant advisories: any advisory whose package appears in any scan.
        relevant = set()
        for _d, _s, running, _acc in scans:
            for key in running:
                for adv_id in self.adv_by_package.get(key, ()):
                    if adv_id not in self.adv_withdrawn:
                        relevant.add(adv_id)

        new_exposures: dict = {}
        for adv_id in sorted(relevant):
            advisory = self.advisories[adv_id]
            key = (advisory["ecosystem"], advisory["package"])

            # Build a merged timeline: scan moments carry the running set;
            # advisory revision moments change this advisory's coverage between
            # scans.  Walking both together lets us open an exposure at the first
            # moment coverage applies (e.g. an amendment day), not just at the
            # next scan day -- which is what keeps opened_day/fix_by correct and
            # preserves rule-4 maximality.
            moments = []
            for scan_day, scan_seq, running, _acc in scans:
                moments.append((scan_day, scan_seq, running))
            for rev_day, rev_seq, *_ in self.adv_revisions.get(adv_id, ()):
                moments.append((rev_day, rev_seq, None))  # advisory revision moment
            moments.sort(key=lambda m: m[:2])

            running = {}  # (ecosystem, package) -> version; updated at scan moments
            opened_day = None
            current_version = None
            seen_scan = False  # world skips advisory moments before first scan
            for day, seq, payload in moments:
                if payload is not None:
                    # Scan moment: replace the running set.
                    running = dict(payload)
                    seen_scan = True
                elif not seen_scan:
                    # Advisory revision before any scan: nothing runs yet,
                    # so no exposure can exist.  (World's rebuild() skips these.)
                    continue
                version = running.get(key)
                if version is None:
                    if opened_day is not None:
                        opened_day = None
                        current_version = None
                    continue
                coverage = self._coverage_at(adv_id, day, seq)
                if coverage is None or not self.inside(key[0], version, coverage[0]):
                    if opened_day is not None:
                        opened_day = None
                        current_version = None
                    continue
                if opened_day is None:
                    opened_day = day
                    current_version = version
                else:
                    current_version = version
            if opened_day is not None:
                new_exposures[adv_id] = {
                    "version": current_version,
                    "opened_day": opened_day,
                    "fix_by": opened_day + band_days(advisory["severity"]),
                }

        # The scan walk only sees advisories that existed at a scan moment.  An
        # advisory published after this deployment's last scan -- or a package
        # the deployment only now runs in a vulnerable version -- is still an
        # open exposure while the current running is vulnerable, and the
        # world's rule-4 audit sees it from truth.  Open those here so a later
        # recompute (for example a late-scan resend) cannot wipe an exposure
        # that was already opened, e.g. by advisory publication.
        current_running = self.deployments[deployment_id]["running"] or {}
        for key, version in current_running.items():
            for adv_id in self.adv_by_package.get(key, ()):
                if adv_id in self.adv_withdrawn or adv_id in new_exposures:
                    continue
                advisory = self.advisories[adv_id]
                if self.inside(key[0], version, advisory["ranges"]):
                    new_exposures[adv_id] = {
                        "version": version,
                        "opened_day": advisory["published_day"],
                        "fix_by": advisory["published_day"] + band_days(advisory["severity"]),
                    }

        old_advs = self.exposures_by_dep.get(deployment_id, set())
        new_advs = set(new_exposures.keys())
        for adv_id in old_advs - new_advs:
            del self.exposures[(deployment_id, adv_id)]
        for adv_id in new_advs | old_advs:
            if adv_id in new_exposures:
                self.exposures[(deployment_id, adv_id)] = new_exposures[adv_id]
            elif (deployment_id, adv_id) in self.exposures:
                del self.exposures[(deployment_id, adv_id)]
        self.exposures_by_dep[deployment_id] = new_advs
        self._exp_sorted = None

    def _recompute_advisory_exposures(self, advisory_id: str):
        """Recompute exposures for every deployment running this advisory's package."""
        advisory = self.advisories[advisory_id]
        key = (advisory["ecosystem"], advisory["package"])
        for deployment_id in self.deployments:
            running = self.deployments[deployment_id]["running"] or {}
            if key in running or any(key in r for _d, _s, r, _acc in self.scans.get(deployment_id, ())):
                self._recompute_deployment_exposures(deployment_id)

    def apply_release(self, ecosystem: str, package: str, version: str,
                      version_order: tuple | None = None,
                      requires: list | None = None):
        if version_order is None:
            version_order = vv.order(ecosystem, version)
        key = (ecosystem, package)
        texts = self.release_texts.setdefault(key, set())
        texts.add(version)
        entries = self.releases.setdefault(key, [])
        index = bisect.bisect_left(entries, (version_order, ""))
        entries.insert(index, (version_order, version))
        self.release_requires[(ecosystem, package, version_order)] = requires or []

    def apply_advisory(self, advisory: dict):
        advisory_id = advisory["advisory_id"]
        self.advisories[advisory_id] = advisory
        advisory.setdefault("amended_day", None)
        advisory.setdefault("withdrawn_day", None)
        key = (advisory["ecosystem"], advisory["package"])
        self.adv_by_package.setdefault(key, []).append(advisory_id)
        # A newly published advisory exposes every deployment already running its
        # package, even when no new scan arrives (the world's rule-4 audit sees
        # these exposures from truth, so the planner must too).
        self._recompute_advisory_exposures(advisory_id)
        self.adv_revisions.setdefault(advisory_id, []).append(
            (advisory["published_day"], 0,
             [{"introduced": one["introduced"], "fixed": one["fixed"],
               "_intro": one["_intro"], "_fixed": one["_fixed"]}
              for one in advisory["ranges"]],
             advisory["severity"]))

    def apply_exploited(self, advisory_id: str, day: int, since: int | None = None,
                        seq: int = 0):
        exploited_day = since if since is not None else day
        self.advisories[advisory_id]["exploited_day"] = exploited_day
        # Record the exploit flag moment so historical (as_of) reads can look
        # up exploited_day as of a given day instead of the current value.
        self.adv_exploits.setdefault(advisory_id, []).append((day, seq, exploited_day))

    def apply_scan(self, deployment_id: str, day: int, packages: list, seq: int = 0):
        running = {
            (one["ecosystem"], one["package"]): one["version"] for one in packages
        }
        # The day this scan request was accepted: the watermark frontier at
        # processing time, advanced by the scan's own day.  A scan dated in the
        # past (a late report) must only be visible to ``known`` reads whose
        # knowledge cutoff is at or after this day, otherwise a scan accepted
        # after ``known`` wrongly rewrites exposures open at ``as_of``.
        accepted_day = max(self.watermark, day)
        self.scans.setdefault(deployment_id, []).append(
            (day, seq, running, accepted_day))
        record = self.deployments[deployment_id]
        last = record["last_scan_day"]
        record["last_scan_day"] = day if last is None else max(last, day)
        if day >= self.watermark:
            record["running"] = running
            self._reassess(deployment_id, day)
        else:
            # Late scan: running reflects the latest scan; recompute exposures
            # against it so the planner sees the current running set.
            latest = max(self.scans[deployment_id], key=lambda s: s[:2])
            record["running"] = dict(latest[2])
            self._recompute_deployment_exposures(deployment_id)

    def apply_change(self, deployment_id: str, day: int, criticality, windows):
        record = self.deployments[deployment_id]
        _, last_criticality, last_windows = record["settings"][-1]
        record["settings"].append((
            day,
            last_criticality if criticality is None else criticality,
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
            team = self.teams.get(scope.split(":", 1)[1])
            if team is not None:
                team["token"] = new_token

    def apply_plan(self, day: int, slots: int, upgrades: list):
        self.plans[day] = {"day": day, "slots": slots, "upgrades": upgrades}

    def apply_yank(self, ecosystem: str, package: str, released_text: str, day: int):
        self.yanked.setdefault((ecosystem, package), []).append({
            "version": released_text, "day": day})

    def apply_freeze(self, deployment_id: str, from_day: int, until_day: int, day: int):
        self.freezes.setdefault(deployment_id, []).append({
            "from": from_day, "until": until_day, "day": day})

    def apply_amendment(self, advisory_id: str, day: int, seq: int,
                        ranges: list | None, severity: int | None):
        advisory = self.advisories[advisory_id]
        if ranges is not None:
            advisory["ranges"] = [{"introduced": one["introduced"], "fixed": one["fixed"],
                                   "_intro": one["_intro"], "_fixed": one["_fixed"]}
                                  for one in ranges]
            advisory["ranges_echo"] = ranges
        if severity is not None:
            advisory["severity"] = severity
        advisory["amended_day"] = day
        self.adv_revisions.setdefault(advisory_id, []).append(
            (day, seq, advisory["ranges"], advisory["severity"]))
        self._recompute_advisory_exposures(advisory_id)

    def apply_withdrawal(self, advisory_id: str, day: int, seq: int):
        advisory = self.advisories[advisory_id]
        advisory["withdrawn_day"] = day
        self.adv_withdrawn[advisory_id] = (day, seq)
        self._recompute_advisory_exposures(advisory_id)

    def apply_acceptance(self, deployment_id: str, advisory_id: str,
                         from_day: int, until_day: int, day: int):
        self.acceptances.setdefault((deployment_id, advisory_id), []).append({
            "from": from_day, "until": until_day, "day": day})

    def apply_idem(self, scope: str, idem: str, path: str, digest: str, status: int,
                   body: object):
        self.idempotency[(scope, idem)] = {
            "path": path, "hash": digest, "status": status, "body": body}

    # ---- dispatch ------------------------------------------------------------------------------

    def dispatch(self, method: str, path: str, auth_header, query: dict,
                 raw_body, idem_header) -> tuple:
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
        # 1) token, 2) permission, 3) path ids, 4) body/header, 5) replay,
        # 6) stale time, 7) domain state.
        if kind == "health" or kind.startswith("test_"):
            scope = None
        else:
            scope = self._authenticate(auth_header)
        self._authorize(kind, scope)
        if kind in ("dep_get", "dep_scan", "dep_change"):
            deployment_id = params["deployment_id"]
            if not vd.ID_RE.fullmatch(deployment_id) or deployment_id not in self.deployments:
                raise Refused("not_found", f"unknown deployment {deployment_id!r}")
            if kind == "dep_get" and scope != "ops":
                if self.deployments[deployment_id]["team_id"] != scope.split(":", 1)[1]:
                    raise Refused("not_found", f"unknown deployment {deployment_id!r}")
        elif kind in ("adv_get", "adv_exploited", "adv_amend", "adv_withdraw"):
            advisory_id = params["advisory_id"]
            if not vd.ID_RE.fullmatch(advisory_id) or advisory_id not in self.advisories:
                raise Refused("not_found", f"unknown advisory {advisory_id!r}")

        if kind in KEYED_MUTATIONS:
            body = self._parse_and_validate(kind, params, raw_body)
            self._check_idempotency_header(idem_header)
            with self.lock:
                return self._keyed_mutation(kind, params, scope, body, idem_header)
        if kind == "exposures":
            return self._read_exposures(scope, query)
        if kind == "summary":
            with self.lock:
                as_of = self._as_of_from_query(query)
                known = self._known_from_query(query, as_of)
                return 200, self._summary(as_of, known)
        if kind == "dep_get":
            with self.lock:
                return 200, {"deployment": self.deployment_record(params["deployment_id"],
                                                                 self._as_of_from_query(query))}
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
        feed_only = ("release", "advise", "adv_exploited", "adv_amend", "adv_withdraw", "yank")
        scanner_only = ("dep_scan",)
        ops_only = ("plan", "token", "dep_change", "adv_get", "summary")
        team_read = ("dep_get", "exposures")
        if kind in feed_only and scope != "feed":
            raise Refused("forbidden", "this caller may not make this call")
        if kind in scanner_only and scope != "scanner":
            raise Refused("forbidden", "this caller may not make this call")
        if kind in ops_only and scope != "ops":
            raise Refused("forbidden", "this caller may not make this call")
        if kind in team_read and scope != "ops" and not scope.startswith("team:"):
            raise Refused("forbidden", "this caller may not make this call")
        if kind == "freeze" and scope != "ops" and not scope.startswith("team:"):
            raise Refused("forbidden", "this caller may not make this call")
        if kind == "acceptance" and scope != "ops" and not scope.startswith("team:"):
            raise Refused("forbidden", "this caller may not make this call")

    def _parse_and_validate(self, kind, params, raw_body):
        if raw_body is None:
            raise vd.Invalid("a body is required")
        body = vd.parse_body(raw_body)
        if kind == "release":
            vd.check_object(body, {"ecosystem", "package", "version", "day", "requires"},
                            {"package", "version", "day"})
            body["_ecosystem"] = vd.ecosystem_of(body)
            vd.as_package(body["package"])
            vd.version_order(body["_ecosystem"], body["version"])
            vd.as_day(body["day"])
            body["_requires"] = vd.as_requires(body.get("requires", []),
                                               body["_ecosystem"], body["package"])
            body["_requires_provided"] = "requires" in body
            return body
        if kind == "advise":
            vd.check_object(body, {"advisory_id", "ecosystem", "package", "ranges",
                                   "severity", "likelihood", "day"},
                            {"advisory_id", "package", "ranges", "severity",
                             "likelihood", "day"})
            body["_ecosystem"] = vd.ecosystem_of(body)
            vd.as_id(body["advisory_id"], "advisory_id")
            vd.as_package(body["package"])
            body["_ranges"] = vd.as_ranges(body["ranges"], body["_ecosystem"])
            vd.as_int(body["severity"], "severity", low=0, high=100)
            vd.as_int(body["likelihood"], "likelihood", low=0, high=1000)
            vd.as_day(body["day"])
            return body
        if kind == "adv_exploited":
            vd.check_object(body, {"day", "since"}, {"day"})
            body["day"] = vd.as_day(body["day"])
            if "since" in body:
                body["_since"] = vd.as_since(body["since"], "since", high=body["day"])
            else:
                body["_since"] = None
            return body
        if kind == "adv_amend":
            vd.check_object(body, {"day", "ranges", "severity"}, {"day"})
            vd.as_day(body["day"])
            has_ranges = "ranges" in body
            has_severity = "severity" in body
            if not has_ranges and not has_severity:
                raise vd.Invalid("an amendment must name ranges and/or severity")
            if has_ranges:
                body["_ecosystem"] = self.advisories[params["advisory_id"]]["ecosystem"]
                body["_ranges"] = vd.as_ranges(body["ranges"], body["_ecosystem"])
            if has_severity:
                vd.as_int(body["severity"], "severity", low=0, high=100)
            return body
        if kind == "adv_withdraw":
            vd.check_object(body, {"day"}, {"day"})
            vd.as_day(body["day"])
            return body
        if kind == "acceptance":
            vd.check_object(body, {"deployment_id", "advisory_id", "until", "day"},
                            {"deployment_id", "advisory_id", "until", "day"})
            vd.as_id(body["deployment_id"], "deployment_id")
            vd.as_id(body["advisory_id"], "advisory_id")
            day = vd.as_day(body["day"])
            until = vd.as_until(body["until"], "until")
            if until < day:
                raise vd.Invalid("until must be at least day")
            body["_day"] = day
            body["_until"] = until
            return body
        if kind == "dep_scan":
            vd.check_object(body, {"day", "packages"}, {"day", "packages"})
            vd.as_day(body["day"])
            packages = body["packages"]
            if not isinstance(packages, list):
                raise vd.Invalid("packages must be a list")
            seen = set()
            normalized = []
            for index, one in enumerate(packages):
                vd.check_object(one, {"ecosystem", "package", "version"},
                                {"package", "version"}, f"packages[{index}]")
                ecosystem = vd.ecosystem_of(one, f"packages[{index}].ecosystem")
                name = vd.as_package(one["package"], f"packages[{index}].package")
                vd.version_order(ecosystem, one["version"], f"packages[{index}].version")
                key = (ecosystem, name)
                if key in seen:
                    raise vd.Invalid(f"package {name!r} listed twice")
                seen.add(key)
                normalized.append({"ecosystem": ecosystem, "package": name,
                                   "version": one["version"]})
            body["_packages"] = normalized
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
        if kind == "yank":
            vd.check_object(body, {"ecosystem", "package", "version", "day"},
                            {"package", "version", "day"})
            body["_ecosystem"] = vd.ecosystem_of(body)
            vd.as_package(body["package"])
            vd.version_order(body["_ecosystem"], body["version"])
            vd.as_day(body["day"])
            return body
        if kind == "freeze":
            vd.check_object(body, {"deployment_id", "from", "until", "day"},
                            {"deployment_id", "from", "until", "day"})
            vd.as_id(body["deployment_id"], "deployment_id")
            day = vd.as_day(body["day"])
            from_day = vd.as_day(body["from"], "from")
            until_day = vd.as_day(body["until"], "until")
            if from_day < day:
                raise vd.Invalid("from must be at least day")
            if until_day < from_day:
                raise vd.Invalid("until must be at least from")
            return body
        raise vd.Invalid(f"unsupported mutation {kind}")

    def _validate_token_body(self, body) -> dict:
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
            vd.as_id(body["team_id"], "team_id")
            if role_value != "team":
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
        else:
            body["_scope"] = name
        body["_token"] = presented
        return body

    def _check_idempotency_header(self, idem_header):
        if idem_header is None:
            raise vd.Invalid("Idempotency-Key is required")
        vd.as_idempotency_key(idem_header)

    # ---- keyed mutations ---------------------------------------------------------------------

    def _keyed_mutation(self, kind, params, scope, body, idem_header):
        path = _canonical_path(kind, params)
        digest = body_hash(_strip_private(body))
        record = self.idempotency.get((scope, idem_header))
        if record is not None:
            if record["path"] != path or record["hash"] != digest:
                raise Refused("idempotency_key_reuse",
                              "this key was used for a different request")
            return record["status"], record["body"]
        day = body["day"]
        # Spec stage 4: scans may lag up to LATE days behind the watermark;
        # every other request keeps the exact watermark rule.
        if kind == "dep_scan":
            if day < self.watermark - LATE:
                response = error_body("stale_time",
                                      "the day is older than the highest accepted day")
                return self._finish_keyed(scope, idem_header, path, digest, 409, response, [])
        elif day < self.watermark:
            response = error_body("stale_time",
                                  "the day is older than the highest accepted day")
            return self._finish_keyed(scope, idem_header, path, digest, 409, response, [])
        if day > self.watermark:
            # Current state is the end of day ``watermark``; snapshot it and any
            # inactive days before ``day`` so they can be read back with as_of.
            self._snapshot_through(day - 1)
        self.sequence += 1
        try:
            status, response, events = self._run_mutation(kind, params, scope, body,
                                                          self.sequence)
        except Refused as refused:
            response = error_body(refused.code, refused.message)
            return self._finish_keyed(scope, idem_header, path, digest,
                                      refused.status, response, [])
        return self._finish_keyed(scope, idem_header, path, digest, status, response,
                                  events)

    def _finish_keyed(self, scope, idem, path, digest, status, response, events):
        if 200 <= status < 300:
            self._summary_cache = None
            self._exposure_query_cache.clear()
        self._record_idem(scope, idem, path, digest, status, response)
        journal = list(events)
        journal.append(("idem", {"scope": scope, "key": idem, "path": path,
                                 "hash": digest, "status": status, "body": response}))
        self._journal(journal)
        return status, response

    def _run_mutation(self, kind, params, scope, body, seq):
        events = []
        if kind == "release":
            ecosystem = body["_ecosystem"]
            package, version = body["package"], body["version"]
            if release_exists(self, ecosystem, package, version):
                raise Refused("already_released",
                              f"{ecosystem} {package} {version} is already released")
            self.apply_release(ecosystem, package, version,
                               requires=body["_requires"])
            self.watermark = max(self.watermark, body["day"])
            events.append(("release", {"ecosystem": ecosystem, "package": package,
                                       "version": version, "day": body["day"],
                                       "requires": body["_requires"]}))
            release_wire = {"ecosystem": ecosystem, "package": package,
                            "version": version, "day": body["day"]}
            if body.get("_requires_provided") or ecosystem != "plain":
                release_wire["requires"] = body["_requires"]
            return 201, {"release": release_wire}, events
        if kind == "advise":
            advisory_id = body["advisory_id"]
            if advisory_id in self.advisories:
                raise Refused("already_exists", f"advisory {advisory_id} exists")
            ecosystem = body["_ecosystem"]
            advisory = {
                "advisory_id": advisory_id,
                "ecosystem": ecosystem,
                "package": body["package"],
                "ranges": [{"introduced": one["introduced"], "fixed": one["fixed"],
                            "_intro": one["_intro"], "_fixed": one["_fixed"]}
                           for one in body["_ranges"]],
                "ranges_echo": body["ranges"],
                "severity": body["severity"],
                "likelihood": body["likelihood"],
                "published_day": body["day"],
                "exploited_day": None,
                "amended_day": None,
                "withdrawn_day": None,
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
            if advisory["withdrawn_day"] is not None:
                raise Refused("withdrawn",
                              f"advisory {advisory_id} is withdrawn")
            since = body.get("_since")
            if since is not None and since < advisory["published_day"]:
                raise Refused("before_publication",
                              f"since {since} is before publication {advisory['published_day']}")
            self.apply_exploited(advisory_id, body["day"], since, seq)
            self.watermark = max(self.watermark, body["day"])
            events.append(("exploited", {"advisory_id": advisory_id,
                                         "day": body["day"], "since": since}))
            return 200, {"advisory": self.advisory_record(advisory_id)}, events
        if kind == "adv_amend":
            advisory_id = params["advisory_id"]
            advisory = self.advisories[advisory_id]
            if advisory["withdrawn_day"] is not None:
                raise Refused("withdrawn",
                              f"advisory {advisory_id} is withdrawn")
            ranges = body.get("_ranges")
            severity = body.get("severity")
            self.apply_amendment(advisory_id, body["day"], seq, ranges, severity)
            self.watermark = max(self.watermark, body["day"])
            events.append(("amend", {"advisory_id": advisory_id, "day": body["day"],
                                     "ranges": body.get("ranges"),
                                     "severity": body.get("severity")}))
            return 200, {"advisory": self.advisory_record(advisory_id)}, events
        if kind == "adv_withdraw":
            advisory_id = params["advisory_id"]
            advisory = self.advisories[advisory_id]
            if advisory["withdrawn_day"] is not None:
                raise Refused("withdrawn",
                              f"advisory {advisory_id} is withdrawn")
            self.apply_withdrawal(advisory_id, body["day"], seq)
            self.watermark = max(self.watermark, body["day"])
            events.append(("withdraw", {"advisory_id": advisory_id, "day": body["day"]}))
            return 200, {"advisory": self.advisory_record(advisory_id)}, events
        if kind == "acceptance":
            deployment_id = body["deployment_id"]
            advisory_id = body["advisory_id"]
            if deployment_id not in self.deployments:
                raise Refused("not_found", f"unknown deployment {deployment_id!r}")
            if scope != "ops" and self.deployments[deployment_id]["team_id"] != \
                    scope.split(":", 1)[1]:
                raise Refused("not_found", f"unknown deployment {deployment_id!r}")
            if advisory_id not in self.advisories or \
                    (deployment_id, advisory_id) not in self.exposures:
                raise Refused("not_exposed",
                              f"no open exposure of {deployment_id!r} to {advisory_id!r}")
            self.apply_acceptance(deployment_id, advisory_id,
                                  body["_day"], body["_until"], body["_day"])
            self.watermark = max(self.watermark, body["_day"])
            acceptance = {"deployment_id": deployment_id, "advisory_id": advisory_id,
                          "from": body["_day"], "until": body["_until"],
                          "day": body["_day"]}
            events.append(("acceptance", acceptance))
            return 201, {"acceptance": acceptance}, events
        if kind == "dep_scan":
            deployment_id = params["deployment_id"]
            for one in body["_packages"]:
                if not release_exists(self, one["ecosystem"], one["package"], one["version"]):
                    raise Refused("unknown_release",
                                  f"{one['ecosystem']} {one['package']} {one['version']} "
                                  "has no release")
            self.apply_scan(deployment_id, body["day"], body["_packages"], seq)
            self.watermark = max(self.watermark, body["day"])
            events.append(("scan", {"deployment_id": deployment_id, "day": body["day"],
                                    "packages": body["_packages"]}))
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
        if kind == "yank":
            ecosystem, package = body["_ecosystem"], body["package"]
            found = find_release(self, ecosystem, package, body["version"])
            if found is None:
                raise Refused("unknown_release",
                              f"{ecosystem} {package} {body['version']} has no release")
            released_text = found[1]
            already_yanked = any(
                row["version"] == released_text
                for row in self.yanked.get((ecosystem, package), ()))
            if already_yanked:
                raise Refused("already_yanked",
                              f"{ecosystem} {package} {released_text} is already yanked")
            self.apply_yank(ecosystem, package, released_text, body["day"])
            self.watermark = max(self.watermark, body["day"])
            events.append(("yank", {"ecosystem": ecosystem, "package": package,
                                    "version": released_text, "day": body["day"]}))
            return 200, {"yank": {"ecosystem": ecosystem, "package": package,
                                   "version": released_text, "day": body["day"]}}, events
        if kind == "freeze":
            deployment_id = body["deployment_id"]
            if deployment_id not in self.deployments:
                raise Refused("not_found", f"unknown deployment {deployment_id!r}")
            if scope != "ops" and self.deployments[deployment_id]["team_id"] != \
                    scope.split(":", 1)[1]:
                raise Refused("not_found", f"unknown deployment {deployment_id!r}")
            self.apply_freeze(deployment_id, body["from"], body["until"], body["day"])
            self.watermark = max(self.watermark, body["day"])
            events.append(("freeze", {"deployment_id": deployment_id,
                                      "from": body["from"], "until": body["until"],
                                      "day": body["day"]}))
            return 201, {"freeze": {"deployment_id": deployment_id,
                                    "from": body["from"], "until": body["until"],
                                    "day": body["day"]}}, events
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
        hook = getattr(self, "journal_hook", None)
        if hook is not None:
            hook(events)

    # ---- as_of history -----------------------------------------------------------------------

    def _snapshot(self) -> dict:
        """A compact copy of the end-of-day state needed for as_of reads."""
        return {
            "exposures": [
                (dep, adv, {
                    "version": exposure["version"],
                    "opened_day": exposure["opened_day"],
                    "fix_by": exposure["fix_by"],
                })
                for (dep, adv), exposure in self.exposures.items()
            ],
            "deployments": {
                dep: {
                    "running": [[eco, pkg, version]
                                for (eco, pkg), version in (record["running"] or {}).items()],
                    "last_scan_day": record["last_scan_day"],
                }
                for dep, record in self.deployments.items()
            },
            "advisories": {adv_id: advisory["exploited_day"]
                           for adv_id, advisory in self.advisories.items()},
            "adv_exploits": {adv_id: [[day, seq, exploited_day]
                                      for day, seq, exploited_day in exploits]
                             for adv_id, exploits in self.adv_exploits.items()},
            "scans": {dep: [[day, seq, [[eco, pkg, version]
                                     for (eco, pkg), version in running.items()], accepted]
                          for day, seq, running, accepted in scans]
                      for dep, scans in self.scans.items()},
            "adv_revisions": {adv_id: [[day, seq, ranges, severity]
                                       for day, seq, ranges, severity in revisions]
                              for adv_id, revisions in self.adv_revisions.items()},
            "adv_withdrawn": {adv_id: [day, seq]
                              for adv_id, (day, seq) in self.adv_withdrawn.items()},
            "acceptances": {f"{dep}|{adv}": [{"from": a["from"], "until": a["until"], "day": a["day"]}
                             for a in accs]
                            for (dep, adv), accs in self.acceptances.items()},
            "sequence": self.sequence,
        }

    def _snapshot_through(self, up_to_day: int):
        """Snapshot the end of every day from ``watermark`` to ``up_to_day``.

        Called when a request with a newer day arrives: the current state is the
        end of ``watermark`` (all day-``watermark`` requests are done) and the
        days in between had no activity, so they share this state.
        """
        day = self.watermark
        while day <= up_to_day:
            self._day_snapshots[day] = self._snapshot()
            day += 1

    def _as_of_material(self, day: int):
        """Return the material needed to read state as of the end of ``day``.

        Returns ``None`` when ``day`` is the current watermark (use live state).
        Otherwise returns ``(exposures, deployments, advisories_exploited)``:
        - exposures: (deployment, advisory) -> {version, opened_day, fix_by}
        - deployments: deployment -> {"running": {(ecosystem, package): version},
                                      "last_scan_day": int | None}
        - advisories_exploited: advisory_id -> exploited_day | None
        """
        if day == self.watermark:
            return None
        snap = self._day_snapshots.get(day)
        if snap is None:
            raise vd.Invalid(f"no recorded state for day {day}")
        exposures = {}
        for dep, adv, exposure in snap["exposures"]:
            exposures[(dep, adv)] = exposure
        deployments = {}
        for dep in snap["deployments"]:
            # Recompute running and last_scan_day from scans up to ``day`` (latest
            # by (day, seq)) instead of reading the end-of-day snapshot, which can
            # be stale when a late scan for ``day`` arrives after the watermark has
            # advanced past ``day`` (Bug 2 updates live record["running"] but not
            # the historical snapshot).  ``exposures`` stay from the snapshot since
            # deployment_record only uses material[1].
            scans = [s for s in self.scans.get(dep, ()) if s[0] <= day]
            running = {}
            last_scan_day = None
            if scans:
                latest = max(scans, key=lambda s: (s[0], s[1]))
                last_scan_day = latest[0]
                # A deployment runs, at a moment, what its last scan up to that
                # moment reported: only the latest scan's packages, not the
                # merge of every scan up to `day` (a later scan can remove a
                # package an earlier scan reported).
                running = dict(latest[2])
            deployments[dep] = {"running": running,
                                "last_scan_day": last_scan_day}
        return exposures, deployments, snap["advisories"]

    def _needs(self, ecosystem: str, package: str, version: str) -> list:
        """What the release of ``(ecosystem, package)`` at ``version`` requires:
        ``[(key, range), ...]``."""
        order = vv.order(ecosystem, version)
        reqs = self.release_requires.get((ecosystem, package, order))
        if not reqs:
            return []
        return [((ecosystem, r["package"]), r["range"]) for r in reqs]

    def _via_for(self, running: dict) -> dict:
        """Top-level package names reaching each running package, sorted, deduped.

        ``running`` maps ``(ecosystem, package) -> version``.  A package is
        top-level when no other running package requires it.  Reaches include
        the package itself when it is top-level.
        """
        edges = {key: [dep for (dep, _r) in self._needs(key[0], key[1], version)
                       if dep in running]
                 for key, version in running.items()}
        required = {dep for found in edges.values() for dep in found}
        via = {key: set() for key in running}
        for top in sorted(set(running) - required):
            seen = set()
            stack = [top]
            while stack:
                key = stack.pop()
                if key not in seen:
                    seen.add(key)
                    via[key].add(top[1])
                    stack.extend(edges[key])
        return {key: sorted(names) for key, names in via.items()}

    # ---- reads ---------------------------------------------------------------------------------

    def _as_of_from_query(self, query: dict) -> int | None:
        """The ``as_of`` day requested by the query, validated against the
        as_of floor and the watermark (422 when out of range)."""
        as_of = None
        if "as_of" in query:
            as_of = vd.as_query_int(query["as_of"], "as_of",
                                    self._as_of_floor, self.watermark)
        return as_of

    def _known_from_query(self, query: dict, as_of: int | None) -> int | None:
        """The ``known`` query parameter: an integer day, at least ``as_of`` when
        both are present, and at most the watermark.

        A read with ``known=K`` returns exposures as they are known at the end of
        day ``K`` (including late scans and revisions that landed after the
        ``as_of`` day), evaluated as of the ``as_of`` day.
        """
        if "known" not in query:
            return None
        known = vd.as_known_query(query["known"], "known", low=0,
                                  high=self.watermark)
        if as_of is None:
            raise vd.Invalid("known requires as_of")
        if known < as_of:
            raise vd.Invalid("known must be at least as_of")
        return known

    def _recompute_exposures_as_of(self, deployment_id: str, known_day: int,
                                   as_of_day: int) -> dict:
        """Recompute one deployment's exposures as of end of ``as_of_day`` from
        live state, moment by moment over every scan on or before ``known_day``.

        ``known_day`` is the latest day whose scans/revisions are known; scans
        dated after it are invisible.  Severity and fix-by are evaluated as of
        ``as_of_day`` (the ``as_of`` read day), so a read with ``known=K`` and
        ``as_of=D`` shows what was known by day K, assessed as of day D.
        """
        # Scan visibility is bounded by ``known_day`` (the latest day whose
        # scans/revisions are known), falling back to ``as_of_day`` when no
        # knowledge cutoff is set.  Since ``known_day >= as_of_day`` whenever
        # both are present, this is the operative restriction: a read with
        # ``known=K`` and ``as_of=D`` shows what was known by day K, assessed
        # as of day D.  Bounding by ``as_of_day`` here wrongly drops late
        # scans accepted after D but <= K that report packages for earlier
        # days, dropping exposures the world still sees at D.
        #
        # A scan is only visible once it has been *accepted* (its request
        # processed).  A late scan dated on/before ``known_day`` but accepted
        # after it must stay out of a ``known`` read, otherwise it wrongly
        # closes exposures that were open at ``as_of``.
        bound_day = known_day if known_day is not None else as_of_day
        scans = sorted(
            s for s in self.scans.get(deployment_id, ())
            if s[0] <= bound_day
            and (known_day is None or s[3] <= known_day))
        if not scans:
            return {}
        relevant = set()
        for _d, _s, running, _acc in scans:
            for key in running:
                for adv_id in self.adv_by_package.get(key, ()):
                    if self.advisories[adv_id]["published_day"] <= as_of_day:
                        relevant.add(adv_id)
        new_exposures: dict = {}
        for adv_id in sorted(relevant):
            advisory = self.advisories[adv_id]
            key = (advisory["ecosystem"], advisory["package"])

            # Merged timeline of scan moments and this advisory's revision
            # moments, so an exposure opens at the first moment coverage applies
            # (e.g. an amendment day) rather than at the next scan day.
            moments = []
            for scan_day, _scan_seq, running, _acc in scans:
                moments.append((scan_day, _scan_seq, running))
            for rev_day, rev_seq, *_ in self.adv_revisions.get(adv_id, ()):
                if rev_day <= bound_day:
                    moments.append((rev_day, rev_seq, None))  # advisory revision moment
            withdrawn = self.adv_withdrawn.get(adv_id)
            if withdrawn is not None:
                wd_day, wd_seq = withdrawn
                if wd_day <= bound_day:
                    moments.append((wd_day, wd_seq, None))  # advisory withdrawal moment
            moments.sort(key=lambda m: m[:2])

            running = {}  # (ecosystem, package) -> version; updated at scan moments
            opened_day = None
            current_version = None
            seen_scan = False  # world skips advisory moments before first scan
            opened_at_as_of = None  # exposure open once all moments up to as_of_day are known
            version_at_as_of = None
            for day, seq, payload in moments:
                if payload is not None:
                    running = dict(payload)
                    seen_scan = True
                elif not seen_scan:
                    continue
                version = running.get(key)
                if version is None:
                    if opened_day is not None:
                        opened_day = None
                        current_version = None
                else:
                    coverage = self._coverage_at(adv_id, day, seq)
                    if coverage is None or not self.inside(key[0], version, coverage[0]):
                        if opened_day is not None:
                            opened_day = None
                            current_version = None
                    elif opened_day is None:
                        opened_day = day
                        current_version = version
                    else:
                        current_version = version
                if day <= as_of_day:
                    opened_at_as_of = opened_day
                    version_at_as_of = current_version
            if opened_at_as_of is not None:
                new_exposures[adv_id] = {
                    "version": version_at_as_of,
                    "opened_day": opened_at_as_of,
                    "fix_by": opened_at_as_of + band_days(
                        self._severity_on(adv_id, as_of_day)),
                }
        return new_exposures

    def _known_material(self, known_day: int, as_of_day: int):
        """Material for an ``as_of`` read with ``known``: exposures and running
        sets recomputed from live state using all scans up to ``known_day``
        (including late scans and revisions that landed later), evaluated as of
        ``as_of_day``.  Returns each advisory's exploited day as known now."""
        exposures: dict = {}
        deployments = {}
        adv_exploited = {}
        for adv_id, advisory in self.advisories.items():
            if advisory["published_day"] <= as_of_day:
                adv_exploited[adv_id] = self._exploited_on(adv_id, known_day)
        for deployment_id in self.deployments:
            # ``known_day`` is always >= ``as_of_day`` when set.  A deployment
            # runs, at the as_of moment, what its last scan up to that moment
            # reported (never the watermark's last scan).  When a knowledge
            # cutoff is set, only scans accepted on/before ``known_day`` count:
            # a late scan accepted after ``known`` must not rewrite the running
            # set the world saw at ``as_of``.
            scans = sorted(
                s for s in self.scans.get(deployment_id, ())
                if s[0] <= as_of_day
                and (known_day is None or s[3] <= known_day))
            running = {}
            last_scan_day = None
            if scans:
                last_scan_day = scans[-1][0]
                running = dict(scans[-1][2])
            deployments[deployment_id] = {
                "running": running,
                "last_scan_day": last_scan_day,
            }
            for adv_id, exp in self._recompute_exposures_as_of(
                    deployment_id, known_day, as_of_day).items():
                exposures[(deployment_id, adv_id)] = exp
        return exposures, deployments, adv_exploited

    def _read_exposures(self, scope, query):
        with self.lock:
            deployment_filter = None
            deployment_raw = query.get("deployment_id")
            if deployment_raw is not None:
                if not isinstance(deployment_raw, str) or not vd.ID_RE.fullmatch(deployment_raw):
                    raise vd.Invalid("deployment_id is not a valid id")
                deployment_filter = deployment_raw
            limit = 100
            if "limit" in query:
                limit = vd.as_query_int(query["limit"], "limit", 1, 500)
            cursor = None
            if "after" in query:
                cursor = vd.as_cursor(query["after"])
            # as_of is checked after limit and after, before any domain lookup.
            as_of = self._as_of_from_query(query)
            known = self._known_from_query(query, as_of)
            ecosystem_filter = None
            if "ecosystem" in query:
                ecosystem_filter = vd.as_ecosystem(query["ecosystem"])
            # All query syntax is checked before any domain lookup.
            if deployment_filter is not None:
                if deployment_filter not in self.deployments:
                    raise Refused("not_found", f"unknown deployment {deployment_filter}")
                if scope != "ops" and self.deployments[deployment_filter]["team_id"] != \
                        scope.split(":", 1)[1]:
                    raise Refused("not_found", f"unknown deployment {deployment_filter}")
            cache_key = (scope, deployment_filter, ecosystem_filter, limit, cursor,
                         as_of, known)
            cached = self._exposure_query_cache.get(cache_key)
            if cached is not None:
                return 200, cached
            day = as_of if as_of is not None else self.watermark
            if known is not None:
                # Read as of `day` using all knowledge up to `known` (live state,
                # including late scans and revisions that landed after `day`).
                material = self._known_material(known, day)
                exposures, _deployments, _adv_exploited = material
                all_rows = sorted(exposures.keys())
            elif as_of is not None:
                # Historical read: recompute from live state.  `known` may be
                # None (no knowledge cutoff), in which case all scans and all
                # exploit flags are visible; otherwise knowledge is cut off at
                # `known`.  Evaluated as of `as_of`.
                material = self._known_material(known, day)
                exposures, _deployments, _adv_exploited = material
                all_rows = sorted(exposures.keys())
            else:
                material = None
                if self._exp_sorted is None:
                    self._exp_sorted = sorted(self.exposures)
                all_rows = self._exp_sorted
            rows = []
            for (deployment_id, advisory_id) in all_rows:
                if deployment_filter is not None and deployment_id != deployment_filter:
                    continue
                if scope != "ops":
                    team_id = self.deployments[deployment_id]["team_id"]
                    if team_id != scope.split(":", 1)[1]:
                        continue
                if ecosystem_filter is not None:
                    advisory = self.advisories[advisory_id]
                    if advisory["ecosystem"] != ecosystem_filter:
                        continue
                rows.append((deployment_id, advisory_id))
            if cursor is not None:
                rows = [row for row in rows if row > cursor]
            page = rows[:limit]
            result = {
                "exposures": [self._exposure_record_at(d, a, day, material)
                              for d, a in page],
                "has_more": len(rows) > limit,
            }
            if len(self._exposure_query_cache) >= MAX_EXPOSURE_CACHE_ENTRIES:
                self._exposure_query_cache.clear()
            self._exposure_query_cache[cache_key] = result
            return 200, result

    def _summary(self, day: int | None = None, known: int | None = None) -> dict:
        if day is None:
            day = self.watermark
        if known is None and self._summary_cache is not None and day == self.watermark:
            return self._summary_cache
        if known is not None:
            # Read with knowledge up to `known`, evaluated as of `day`.
            exposures, _deployments, adv_exploited = self._known_material(known, day)
            get_exploited = lambda adv: adv_exploited[adv]
            get_severity = lambda adv: self._severity_on(adv, day)
        elif day != self.watermark:
            # Historical read with no knowledge cutoff: recompute from live state
            # using scans up to `day`, evaluated as of `day`.  `known_day=None`
            # keeps exploit-flag visibility gated only by `since <= day` (a flag
            # reported after `as_of` day is still visible), matching
            # `_exploited_on(adv_id, None)`.
            exposures, _deployments, adv_exploited = self._known_material(None, day)
            get_exploited = lambda adv: adv_exploited[adv]
            get_severity = lambda adv: self._severity_on(adv, day)
        else:
            exposures = self.exposures
            get_exploited = lambda adv: self.advisories[adv]["exploited_day"]
            get_severity = lambda adv: self.advisories[adv]["severity"]
        open_count = 0
        overdue = 0
        exploited_open = 0
        risk = 0
        for (deployment_id, advisory_id), exposure in exposures.items():
            accepted = self._accepted_until(deployment_id, advisory_id, day) is not None
            if not accepted:
                advisory = self.advisories[advisory_id]
                exploited_day = get_exploited(advisory_id)
                factor = EXPLOITED_FACTOR if (
                    exploited_day is not None and exploited_day <= day) else 1
                late = OVERDUE_FACTOR if day > exposure["fix_by"] else 1
                severity = get_severity(advisory_id)
                risk += (self.criticality_at(deployment_id, day) * severity
                         * factor * late)
                if day > exposure["fix_by"]:
                    overdue += 1
            # `exploited_open` counts every open exposure whose advisory was
            # exploited on/before `day`, accepted ones included -- matching
            # `sum(e["exploited"] for e in want)` in the world's rows_at.
            exploited_day = get_exploited(advisory_id)
            if exploited_day is not None and exploited_day <= day:
                exploited_open += 1
            # Accepted exposures weigh nothing and are not overdue, but the
            # world's shown() includes them in len(shown), so open_exposures
            # counts every exposure (accepted included).
            open_count += 1
        result = {"day": day, "open_exposures": open_count,
                  "overdue": overdue, "exploited_open": exploited_open,
                  "risk": risk}
        if day == self.watermark:
            self._summary_cache = result
        return result

    # ---- test endpoints --------------------------------------------------------------------------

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
        from .persist import snapshot_and_truncate
        for name in ("watermark", "teams", "deployments", "releases", "release_texts",
                     "release_requires", "advisories", "adv_by_package",
                     "exposures", "exposures_by_dep", "plans", "idempotency",
                     "tokens_held", "caller_tokens", "token_owner", "yanked",
                     "freezes", "_day_snapshots", "_as_of_floor", "_exp_sorted",
                     "_summary_cache", "_exposure_query_cache",
                     "scans", "adv_revisions", "adv_exploits", "adv_withdrawn", "acceptances",
                     "sequence"):
            setattr(self, name, getattr(new_state, name))
        snapshot_and_truncate(self)


KEYED_MUTATIONS = {"release", "advise", "adv_exploited", "adv_amend", "adv_withdraw",
                   "acceptance", "dep_scan", "dep_change", "token", "plan", "yank", "freeze"}


def _strip_private(body: dict) -> dict:
    return {name: value for name, value in body.items() if not name.startswith("_")}


def _canonical_path(kind: str, params: dict) -> str:
    if kind == "release":
        return "/releases"
    if kind == "advise":
        return "/advisories"
    if kind == "adv_exploited":
        return f"/advisories/{params['advisory_id']}/exploited"
    if kind == "adv_amend":
        return f"/advisories/{params['advisory_id']}/amendments"
    if kind == "adv_withdraw":
        return f"/advisories/{params['advisory_id']}/withdrawal"
    if kind == "acceptance":
        return "/acceptances"
    if kind == "dep_scan":
        return f"/deployments/{params['deployment_id']}/scans"
    if kind == "dep_change":
        return f"/deployments/{params['deployment_id']}/changes"
    if kind == "token":
        return "/tokens"
    if kind == "plan":
        return "/plans"
    if kind == "yank":
        return "/yanks"
    if kind == "freeze":
        return "/freezes"
    return f"/{kind}"


def _advisory_wire(advisory: dict) -> dict:
    return {
        "advisory_id": advisory["advisory_id"],
        "ecosystem": advisory["ecosystem"],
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
    ("POST", "/advisories/{advisory_id}/amendments", "adv_amend", {}),
    ("POST", "/advisories/{advisory_id}/withdrawal", "adv_withdraw", {}),
    ("GET", "/advisories/{advisory_id}", "adv_get", {}),
    ("POST", "/deployments/{deployment_id}/scans", "dep_scan", {}),
    ("POST", "/deployments/{deployment_id}/changes", "dep_change", {}),
    ("GET", "/deployments/{deployment_id}", "dep_get", {}),
    ("GET", "/exposures", "exposures", {}),
    ("POST", "/tokens", "token", {}),
    ("POST", "/plans", "plan", {}),
    ("POST", "/yanks", "yank", {}),
    ("POST", "/freezes", "freeze", {}),
    ("POST", "/acceptances", "acceptance", {}),
    ("GET", "/summary", "summary", {}),
]


def _match_route(method: str, path: str):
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


def validate_reset_body(body) -> "State":
    """Validate a POST /_test/reset body fully, then build the fresh state."""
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
