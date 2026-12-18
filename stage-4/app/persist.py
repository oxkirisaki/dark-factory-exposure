"""Crash-safe durability, export and import for the Stage-4 service.

The live state is in memory.  A durable snapshot plus an append-only journal
make every acknowledged mutation replayable after an unclean process/container
restart.  The journal is flushed to the OS before the response is sent and
fsynced by a background pass; snapshots are written atomically.

The export format is Stage 4's own and additionally carries each release's
`requires`, the end-of-day snapshots used for `as_of` reads, the `as_of`
floor imposed by an import, and the stage-4 state (scans, advisory revisions,
withdrawals, acceptances, sequence).  ``POST /_test/import`` additionally
accepts Stage-3, Stage-2 and Stage-1 exports: a Stage-3 import starts the
stage-4 state empty and continues from the export's watermark.
"""
from __future__ import annotations

import hashlib
import json
import os
import threading

from . import validate as vd
from . import versions as vv
from .core import State

MARKER = "exposure-stage4-exposure-service"
FORMAT_VERSION = 4
STAGE3_MARKER = "exposure-stage3-exposure-service"
STAGE3_FORMAT_VERSION = 3
STAGE2_MARKER = "exposure-stage2-exposure-service"
STAGE2_FORMAT_VERSION = 2
STAGE1_MARKER = "exposure-stage1-exposure-service"
STAGE1_FORMAT_VERSION = 1
SNAPSHOT_EVERY = 2048
FSYNC_PERIOD = 0.2
SNAPSHOT_NAME = "snapshot.json"
JOURNAL_NAME = "wal.jsonl"


def _fsync_dir(path: str):
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _atomic_write(path: str, data: bytes, fsync: bool = True):
    tmp = f"{path}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    try:
        os.write(fd, data)
        if fsync:
            os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)
    if fsync:
        _fsync_dir(os.path.dirname(path) or ".")


# ---- Stage-2 state serialisation --------------------------------------------------------

def state_payload(state: State) -> dict:
    """The full Stage-2 state as JSON-safe data."""
    releases = []
    for (ecosystem, package), entries in sorted(state.releases.items()):
        releases.append({
            "ecosystem": ecosystem,
            "package": package,
            "versions": [text for _order, text in entries],
        })
    release_requires = []
    for (ecosystem, package, order), reqs in sorted(
            state.release_requires.items(), key=lambda item: item[0]):
        text = next((t for o, t in state.releases.get((ecosystem, package), ())
                     if o == order), None)
        if text is None:
            continue
        release_requires.append({
            "ecosystem": ecosystem,
            "package": package,
            "version": text,
            "requires": [{"package": one["package"], "range": {
                          "introduced": one["range"]["introduced"],
                          "fixed": one["range"]["fixed"]}} for one in reqs],
        })
    deployments = {}
    for deployment_id, row in state.deployments.items():
        running = None
        if row["running"] is not None:
            running = [
                {"ecosystem": ecosystem, "package": package, "version": version}
                for (ecosystem, package), version in sorted(
                    row["running"].items(), key=lambda item: (item[0][0], item[0][1]))
            ]
        deployments[deployment_id] = {
            "deployment_id": deployment_id,
            "team_id": row["team_id"],
            "settings": [[day, criticality, list(windows)]
                         for day, criticality, windows in row["settings"]],
            "running": running,
            "last_scan_day": row["last_scan_day"],
        }
    advisories = {}
    for advisory_id, advisory in state.advisories.items():
        advisories[advisory_id] = {
            "advisory_id": advisory_id,
            "ecosystem": advisory["ecosystem"],
            "package": advisory["package"],
            "ranges": [{"introduced": one["introduced"], "fixed": one["fixed"]}
                       for one in advisory["ranges"]],
            "severity": advisory["severity"],
            "likelihood": advisory["likelihood"],
            "published_day": advisory["published_day"],
            "exploited_day": advisory["exploited_day"],
            "amended_day": advisory.get("amended_day"),
            "withdrawn_day": advisory.get("withdrawn_day"),
        }
    yanks = []
    for (ecosystem, package), rows in sorted(state.yanked.items()):
        for row in rows:
            yanks.append({"ecosystem": ecosystem, "package": package,
                          "version": row["version"], "day": row["day"]})
    freezes = []
    for deployment_id, rows in sorted(state.freezes.items()):
        for row in rows:
            freezes.append({"deployment_id": deployment_id, "from": row["from"],
                            "until": row["until"], "day": row["day"]})
    scans = {}
    for dep, scan_list in state.scans.items():
        scans[dep] = [[day, seq, [{"ecosystem": eco, "package": pkg, "version": version}
                                  for (eco, pkg), version in running.items()], accepted]
                      for day, seq, running, accepted in scan_list]
    adv_revisions = {}
    for adv_id, rev_list in state.adv_revisions.items():
        adv_revisions[adv_id] = [[day, seq, ranges, severity]
                                 for day, seq, ranges, severity in rev_list]
    adv_withdrawn = {adv_id: [day, seq]
                     for adv_id, (day, seq) in state.adv_withdrawn.items()}
    acceptances = {}
    for (dep, adv), acc_list in state.acceptances.items():
        acceptances[f"{dep}|{adv}"] = [
            {"from": a["from"], "until": a["until"], "day": a["day"]} for a in acc_list]
    return {
        "watermark": state.watermark,
        "teams": {team_id: dict(row) for team_id, row in state.teams.items()},
        "deployments": deployments,
        "releases": releases,
        "advisories": advisories,
        "exposures": [[deployment_id, advisory_id, dict(row)]
                      for (deployment_id, advisory_id), row in state.exposures.items()],
        "plans": [[day, dict(plan)] for day, plan in state.plans.items()],
        "idempotency": [[list(pair), dict(row)]
                        for pair, row in state.idempotency.items()],
        "tokens_held": sorted(state.tokens_held),
        "caller_tokens": dict(state.caller_tokens),
        "release_requires": release_requires,
        "_day_snapshots": state._day_snapshots,
        "_as_of_floor": state._as_of_floor,
        "yanks": yanks,
        "freezes": freezes,
        "scans": scans,
        "adv_revisions": adv_revisions,
        "adv_withdrawn": adv_withdrawn,
        "acceptances": acceptances,
        "sequence": state.sequence,
    }


def _check_object(value, allowed: set, required: set, field: str):
    if not isinstance(value, dict):
        raise vd.Invalid(f"{field} must be an object")
    extra = set(value) - allowed
    if extra:
        raise vd.Invalid(f"{field} has unknown field(s): {sorted(extra)}")
    missing = required - set(value)
    if missing:
        raise vd.Invalid(f"{field} is missing field(s): {sorted(missing)}")


def load_payload(state: State, payload: dict):
    """Rebuild in-memory state from a validated Stage-2 payload."""
    state.reset_state()
    _check_object(payload, {
        "watermark", "teams", "deployments", "releases", "advisories", "exposures",
        "plans", "idempotency", "tokens_held", "caller_tokens", "release_requires",
        "_day_snapshots", "_as_of_floor", "yanks", "freezes",
        "scans", "adv_revisions", "adv_withdrawn", "acceptances", "sequence",
    }, {
        "watermark", "teams", "deployments", "releases", "advisories", "exposures",
        "plans", "idempotency", "tokens_held", "caller_tokens", "yanks", "freezes",
    }, "state")
    state.watermark = vd.as_int(payload["watermark"], "watermark", low=0)

    if not isinstance(payload["teams"], dict):
        raise vd.Invalid("teams must be an object")
    for team_id, row in payload["teams"].items():
        _check_object(row, {"team_id", "token"}, {"team_id", "token"}, "team")
        checked_id = vd.as_id(row["team_id"], "team_id")
        presented = vd.as_nonempty_str(row["token"], "token")
        state.teams[checked_id] = {"team_id": checked_id, "token": presented}

    if not isinstance(payload["deployments"], dict):
        raise vd.Invalid("deployments must be an object")
    for deployment_id, row in payload["deployments"].items():
        _check_object(row, {"deployment_id", "team_id", "settings", "running",
                             "last_scan_day"},
                      {"deployment_id", "team_id", "settings", "running",
                       "last_scan_day"}, "deployment")
        checked_id = vd.as_id(row["deployment_id"], "deployment_id")
        team_id = vd.as_id(row["team_id"], "team_id")
        settings = []
        for entry in row["settings"]:
            if not isinstance(entry, list) or len(entry) != 3:
                raise vd.Invalid("invalid deployment settings")
            day = vd.as_int(entry[0], "settings day", low=0)
            criticality = vd.as_int(entry[1], "criticality", low=1, high=5)
            windows = vd.as_windows(entry[2])
            settings.append((day, criticality, windows))
        if not settings:
            raise vd.Invalid("deployment settings must not be empty")
        running = None
        if row["running"] is not None:
            if not isinstance(row["running"], list):
                raise vd.Invalid("deployment running must be a list")
            running = {}
            for one in row["running"]:
                _check_object(one, {"ecosystem", "package", "version"},
                              {"ecosystem", "package", "version"}, "running package")
                ecosystem = vd.as_ecosystem(one["ecosystem"])
                package = vd.as_package(one["package"])
                vd.version_order(ecosystem, one["version"])
                key = (ecosystem, package)
                if key in running:
                    raise vd.Invalid("duplicate running package")
                running[key] = one["version"]
        last_scan = row["last_scan_day"]
        if last_scan is not None:
            last_scan = vd.as_int(last_scan, "last_scan_day", low=0)
        state.deployments[checked_id] = {
            "deployment_id": checked_id, "team_id": team_id,
            "settings": settings, "running": running, "last_scan_day": last_scan}

    if not isinstance(payload["releases"], list):
        raise vd.Invalid("releases must be a list")
    for row in payload["releases"]:
        _check_object(row, {"ecosystem", "package", "versions"},
                      {"ecosystem", "package", "versions"}, "release")
        ecosystem = vd.as_ecosystem(row["ecosystem"])
        package = vd.as_package(row["package"])
        if not isinstance(row["versions"], list):
            raise vd.Invalid("release versions must be a list")
        key = (ecosystem, package)
        entries = []
        texts = set()
        seen_orders = set()
        for version in row["versions"]:
            version_order = vd.version_order(ecosystem, version)
            if version_order in seen_orders:
                raise vd.Invalid(f"duplicate release {ecosystem} {package} {version}")
            seen_orders.add(version_order)
            texts.add(version)
            entries.append((version_order, version))
        entries.sort(key=lambda item: item[0])
        state.releases[key] = entries
        state.release_texts[key] = texts

    release_requires = payload.get("release_requires")
    if release_requires is not None:
        if not isinstance(release_requires, list):
            raise vd.Invalid("release_requires must be a list")
        for row in release_requires:
            _check_object(row, {"ecosystem", "package", "version", "requires"},
                          {"ecosystem", "package", "version", "requires"},
                          "release_require")
            ecosystem = vd.as_ecosystem(row["ecosystem"])
            package = vd.as_package(row["package"])
            version = vd.as_nonempty_str(row["version"], "version")
            version_order = vd.version_order(ecosystem, version)
            state.release_requires[(ecosystem, package, version_order)] = \
                vd.as_requires(row["requires"], ecosystem, package)

    if not isinstance(payload["advisories"], dict):
        raise vd.Invalid("advisories must be an object")
    for advisory_id, row in payload["advisories"].items():
        _check_object(row, {"advisory_id", "ecosystem", "package", "ranges", "severity",
                             "likelihood", "published_day", "exploited_day",
                             "amended_day", "withdrawn_day"},
                      {"advisory_id", "ecosystem", "package", "ranges", "severity",
                       "likelihood", "published_day", "exploited_day"}, "advisory")
        checked_id = vd.as_id(row["advisory_id"], "advisory_id")
        ecosystem = vd.as_ecosystem(row["ecosystem"])
        package = vd.as_package(row["package"])
        ranges = vd.as_ranges(row["ranges"], ecosystem)
        severity = vd.as_int(row["severity"], "severity", low=0, high=100)
        likelihood = vd.as_int(row["likelihood"], "likelihood", low=0, high=1000)
        published = vd.as_int(row["published_day"], "published_day", low=0)
        exploited = row["exploited_day"]
        if exploited is not None:
            exploited = vd.as_int(exploited, "exploited_day", low=0)
        state.advisories[checked_id] = {
            "advisory_id": checked_id, "ecosystem": ecosystem, "package": package,
            "ranges": ranges, "ranges_echo": row["ranges"], "severity": severity,
            "likelihood": likelihood, "published_day": published,
            "exploited_day": exploited,
            "amended_day": row.get("amended_day"),
            "withdrawn_day": row.get("withdrawn_day")}
        state.adv_by_package.setdefault((ecosystem, package), []).append(checked_id)

    if not isinstance(payload["exposures"], list):
        raise vd.Invalid("exposures must be a list")
    for row in payload["exposures"]:
        if not isinstance(row, list) or len(row) != 3:
            raise vd.Invalid("invalid exposure")
        deployment_id = vd.as_id(row[0], "deployment_id")
        advisory_id = vd.as_id(row[1], "advisory_id")
        exposure = row[2]
        _check_object(exposure, {"version", "opened_day", "fix_by"},
                      {"version", "opened_day", "fix_by"}, "exposure")
        if deployment_id not in state.deployments:
            raise vd.Invalid(f"exposure for unknown deployment {deployment_id}")
        if advisory_id not in state.advisories:
            raise vd.Invalid(f"exposure for unknown advisory {advisory_id}")
        ecosystem = state.advisories[advisory_id]["ecosystem"]
        version = vd.as_nonempty_str(exposure["version"], "version")
        vd.version_order(ecosystem, version)
        opened = vd.as_int(exposure["opened_day"], "opened_day", low=0)
        fix_by = vd.as_int(exposure["fix_by"], "fix_by", low=0)
        state.exposures[(deployment_id, advisory_id)] = {
            "version": version, "opened_day": opened, "fix_by": fix_by}
        state.exposures_by_dep.setdefault(deployment_id, set()).add(advisory_id)

    if not isinstance(payload["plans"], list):
        raise vd.Invalid("plans must be a list")
    for row in payload["plans"]:
        if not isinstance(row, list) or len(row) != 2:
            raise vd.Invalid("invalid plan")
        day = vd.as_int(row[0], "plan day", low=0)
        plan = row[1]
        _check_object(plan, {"day", "slots", "upgrades"}, {"day", "slots", "upgrades"},
                      "plan")
        slots = vd.as_int(plan["slots"], "slots", low=0, high=1000)
        upgrades = []
        seen = set()
        for one in plan["upgrades"]:
            _check_object(one, {"deployment_id", "ecosystem", "package", "version"},
                          {"deployment_id", "ecosystem", "package", "version"},
                          "plan upgrade")
            deployment_id = vd.as_id(one["deployment_id"], "deployment_id")
            ecosystem = vd.as_ecosystem(one["ecosystem"])
            package = vd.as_package(one["package"])
            vd.version_order(ecosystem, one["version"])
            if deployment_id not in state.deployments:
                raise vd.Invalid(f"plan upgrade for unknown deployment {deployment_id}")
            pair = (deployment_id, ecosystem, package)
            if pair in seen:
                raise vd.Invalid("duplicate plan upgrade")
            seen.add(pair)
            upgrades.append({"deployment_id": deployment_id, "ecosystem": ecosystem,
                             "package": package, "version": one["version"]})
        state.plans[day] = {"day": day, "slots": slots, "upgrades": upgrades}

    if not isinstance(payload["idempotency"], list):
        raise vd.Invalid("idempotency must be a list")
    for row in payload["idempotency"]:
        if not isinstance(row, list) or len(row) != 2:
            raise vd.Invalid("invalid idempotency record")
        pair, record = row
        if not isinstance(pair, list) or len(pair) != 2:
            raise vd.Invalid("invalid idempotency pair")
        scope, idem = pair
        if not isinstance(scope, str) or not isinstance(idem, str):
            raise vd.Invalid("invalid idempotency pair")
        _check_object(record, {"path", "hash", "status", "body"},
                      {"path", "hash", "status", "body"}, "idempotency record")
        path = vd.as_str(record["path"], "path")
        digest = vd.as_str(record["hash"], "hash")
        status = vd.as_int(record["status"], "status", low=100, high=599)
        state.idempotency[(scope, idem)] = {
            "path": path, "hash": digest, "status": status, "body": record["body"]}

    if not isinstance(payload["tokens_held"], list):
        raise vd.Invalid("tokens_held must be a list")
    for token in payload["tokens_held"]:
        state.tokens_held.add(vd.as_nonempty_str(token, "token"))
    if not isinstance(payload["caller_tokens"], dict):
        raise vd.Invalid("caller_tokens must be an object")
    for scope, presented in payload["caller_tokens"].items():
        presented = vd.as_nonempty_str(presented, "token")
        state.caller_tokens[scope] = presented
        state.token_owner[presented] = scope
    for team_id, row in state.teams.items():
        if state.caller_tokens.get(f"team:{team_id}") != row["token"]:
            raise vd.Invalid("team token mismatch")

    if not isinstance(payload["yanks"], list):
        raise vd.Invalid("yanks must be a list")
    for row in payload["yanks"]:
        _check_object(row, {"ecosystem", "package", "version", "day"},
                      {"ecosystem", "package", "version", "day"}, "yank")
        ecosystem = vd.as_ecosystem(row["ecosystem"])
        package = vd.as_package(row["package"])
        version = vd.as_nonempty_str(row["version"], "version")
        vd.version_order(ecosystem, version)
        day = vd.as_int(row["day"], "day", low=0)
        state.yanked.setdefault((ecosystem, package), []).append({
            "version": version, "day": day})

    if not isinstance(payload["freezes"], list):
        raise vd.Invalid("freezes must be a list")
    for row in payload["freezes"]:
        _check_object(row, {"deployment_id", "from", "until", "day"},
                      {"deployment_id", "from", "until", "day"}, "freeze")
        deployment_id = vd.as_id(row["deployment_id"], "deployment_id")
        if deployment_id not in state.deployments:
            raise vd.Invalid(f"freeze for unknown deployment {deployment_id}")
        from_day = vd.as_int(row["from"], "from", low=0)
        until_day = vd.as_int(row["until"], "until", low=0)
        day = vd.as_int(row["day"], "day", low=0)
        state.freezes.setdefault(deployment_id, []).append({
            "from": from_day, "until": until_day, "day": day})

    # ---- Stage-4 state -------------------------------------------------------

    scans = payload.get("scans")
    if scans is not None:
        if not isinstance(scans, dict):
            raise vd.Invalid("scans must be an object")
        for dep, scan_list in scans.items():
            if not isinstance(dep, str) or not vd.ID_RE.fullmatch(dep):
                raise vd.Invalid(f"invalid scan deployment id {dep!r}")
            if dep not in state.deployments:
                raise vd.Invalid(f"scan for unknown deployment {dep}")
            if not isinstance(scan_list, list):
                raise vd.Invalid(f"scans for {dep} must be a list")
            parsed = []
            for entry in scan_list:
                if not isinstance(entry, list) or len(entry) not in (3, 4):
                    raise vd.Invalid("invalid scan entry")
                day = vd.as_int(entry[0], "scan day", low=0)
                seq = vd.as_int(entry[1], "scan seq", low=0)
                packages = entry[2]
                accepted = entry[3] if len(entry) == 4 else day
                if not isinstance(packages, list):
                    raise vd.Invalid("scan packages must be a list")
                running = {}
                for one in packages:
                    _check_object(one, {"ecosystem", "package", "version"},
                                  {"ecosystem", "package", "version"}, "scan package")
                    ecosystem = vd.as_ecosystem(one["ecosystem"])
                    package = vd.as_package(one["package"])
                    vd.version_order(ecosystem, one["version"])
                    key = (ecosystem, package)
                    if key in running:
                        raise vd.Invalid("duplicate package in scan")
                    running[key] = one["version"]
                parsed.append((day, seq, running, accepted))
            state.scans[dep] = parsed

    adv_revisions = payload.get("adv_revisions")
    if adv_revisions is not None:
        if not isinstance(adv_revisions, dict):
            raise vd.Invalid("adv_revisions must be an object")
        for adv_id, rev_list in adv_revisions.items():
            if not isinstance(adv_id, str) or not vd.ID_RE.fullmatch(adv_id):
                raise vd.Invalid(f"invalid advisory id {adv_id!r}")
            if adv_id not in state.advisories:
                raise vd.Invalid(f"revision for unknown advisory {adv_id}")
            if not isinstance(rev_list, list):
                raise vd.Invalid(f"revisions for {adv_id} must be a list")
            parsed = []
            for entry in rev_list:
                if not isinstance(entry, list) or len(entry) != 4:
                    raise vd.Invalid("invalid revision entry")
                day = vd.as_int(entry[0], "revision day", low=0)
                seq = vd.as_int(entry[1], "revision seq", low=0)
                ranges = entry[2]
                severity = vd.as_int(entry[3], "severity", low=0, high=100)
                parsed_ranges = []
                if not isinstance(ranges, list):
                    raise vd.Invalid("revision ranges must be a list")
                for one in ranges:
                    _check_object(one, {"introduced", "fixed", "_intro", "_fixed"},
                                  {"introduced", "fixed", "_intro", "_fixed"},
                                  "revision range")
                    parsed_ranges.append({
                        "introduced": one["introduced"],
                        "fixed": one["fixed"],
                        "_intro": one["_intro"],
                        "_fixed": one["_fixed"],
                    })
                parsed.append((day, seq, parsed_ranges, severity))
            state.adv_revisions[adv_id] = parsed

    adv_withdrawn = payload.get("adv_withdrawn")
    if adv_withdrawn is not None:
        if not isinstance(adv_withdrawn, dict):
            raise vd.Invalid("adv_withdrawn must be an object")
        for adv_id, entry in adv_withdrawn.items():
            if not isinstance(adv_id, str) or not vd.ID_RE.fullmatch(adv_id):
                raise vd.Invalid(f"invalid advisory id {adv_id!r}")
            if adv_id not in state.advisories:
                raise vd.Invalid(f"withdrawal for unknown advisory {adv_id}")
            if not isinstance(entry, list) or len(entry) != 2:
                raise vd.Invalid("invalid withdrawal entry")
            day = vd.as_int(entry[0], "withdrawal day", low=0)
            seq = vd.as_int(entry[1], "withdrawal seq", low=0)
            state.adv_withdrawn[adv_id] = (day, seq)

    acceptances = payload.get("acceptances")
    if acceptances is not None:
        if not isinstance(acceptances, dict):
            raise vd.Invalid("acceptances must be an object")
        for key, acc_list in acceptances.items():
            if not isinstance(key, str) or "|" not in key:
                raise vd.Invalid(f"invalid acceptance key {key!r}")
            dep, adv = key.split("|", 1)
            if not vd.ID_RE.fullmatch(dep) or not vd.ID_RE.fullmatch(adv):
                raise vd.Invalid(f"invalid acceptance key {key!r}")
            if dep not in state.deployments:
                raise vd.Invalid(f"acceptance for unknown deployment {dep}")
            if adv not in state.advisories:
                raise vd.Invalid(f"acceptance for unknown advisory {adv}")
            if not isinstance(acc_list, list):
                raise vd.Invalid(f"acceptances for {key} must be a list")
            parsed = []
            for one in acc_list:
                _check_object(one, {"from", "until", "day"},
                              {"from", "until", "day"}, "acceptance")
                from_day = vd.as_int(one["from"], "acceptance from", low=0)
                until_day = vd.as_int(one["until"], "acceptance until", low=0)
                acc_day = vd.as_int(one["day"], "acceptance day", low=0)
                parsed.append({"from": from_day, "until": until_day, "day": acc_day})
            state.acceptances[(dep, adv)] = parsed

    sequence = payload.get("sequence")
    if sequence is not None:
        state.sequence = vd.as_int(sequence, "sequence", low=0)

    snapshots = payload.get("_day_snapshots")
    if snapshots is not None:
        if not isinstance(snapshots, dict):
            raise vd.Invalid("_day_snapshots must be an object")
        restored = {}
        for day_text, snap in snapshots.items():
            try:
                day = int(day_text)
            except (TypeError, ValueError):
                raise vd.Invalid("_day_snapshots keys must be days")
            restored[day] = snap
        state._day_snapshots = restored
    state._as_of_floor = vd.as_int(payload.get("_as_of_floor", 0), "_as_of_floor",
                                   low=0)


# ---- journal ---------------------------------------------------------------------------

class Journal:
    """The append-only durable journal, one response batch per line."""

    def __init__(self, state_dir: str):
        self.dir = state_dir
        os.makedirs(state_dir, exist_ok=True)
        self.path = os.path.join(state_dir, JOURNAL_NAME)
        self.snapshot_path = os.path.join(state_dir, SNAPSHOT_NAME)
        self.seq = 0
        self.offset = 0
        self.since_snapshot = 0
        self.fh = open(self.path, "ab+")
        self.offset = os.fstat(self.fh.fileno()).st_size
        self._state = None
        self._io_lock = threading.Lock()
        self._stop = threading.Event()
        self._closed = False
        self._worker = threading.Thread(target=self._loop, daemon=True,
                                        name="journal-fsync")
        self._worker.start()

    def _loop(self):
        while not self._stop.wait(FSYNC_PERIOD):
            with self._io_lock:
                try:
                    os.fsync(self.fh.fileno())
                except (OSError, ValueError):
                    pass
            state = self._state
            if state is not None and self.since_snapshot >= SNAPSHOT_EVERY:
                try:
                    self._take_snapshot(state)
                except OSError:
                    pass

    def _take_snapshot(self, state: State):
        """Snapshot and truncate without losing a concurrently appended batch.

        The state lock is always acquired before the journal I/O lock.  Request
        mutations use the same order, so no batch can be appended between the
        snapshot's captured sequence and the journal truncation.
        """
        with state.lock:
            with self._io_lock:
                self._write_snapshot(state)

    def _write_snapshot(self, state: State):
        if self._closed:
            raise ValueError("journal is closed")
        payload = state_payload(state)
        data = json.dumps({"base_seq": self.seq, "state": payload},
                          separators=(",", ":"), ensure_ascii=True).encode("utf-8")
        # The snapshot is durable before the journal is truncated.  If the
        # process dies between these operations, startup skips the older WAL
        # lines covered by the snapshot.
        _atomic_write(self.snapshot_path, data, fsync=True)
        self.fh.truncate(0)
        self.fh.flush()
        try:
            os.fsync(self.fh.fileno())
        except (OSError, ValueError):
            pass
        self.offset = 0
        self.since_snapshot = 0

    def close(self):
        if self._closed:
            return
        self._stop.set()
        self._worker.join()
        self._state = None
        with self._io_lock:
            self._closed = True
            try:
                self.fh.close()
            except OSError:
                pass

    def append(self, mutations: list, idem: dict):
        state = self._state
        if state is None:
            with self._io_lock:
                self._append(mutations, idem)
            return
        # Match _take_snapshot's lock order.  RLock makes this safe when the
        # caller already owns the state lock for the in-memory mutation.
        with state.lock:
            with self._io_lock:
                self._append(mutations, idem)

    def _append(self, mutations: list, idem: dict):
        if self._closed:
            raise ValueError("journal is closed")
        self.seq += 1
        line = json.dumps({"seq": self.seq, "m": mutations, "idem": idem},
                          separators=(",", ":"), ensure_ascii=True)
        raw = (line + "\n").encode("utf-8")
        self.fh.write(raw)
        self.fh.flush()
        self.offset += len(raw)
        self.since_snapshot += 1

    def snapshot(self, state: State):
        with state.lock:
            with self._io_lock:
                self._write_snapshot(state)

    def replay(self, state: State):
        base = 0
        if os.path.exists(self.snapshot_path):
            with open(self.snapshot_path, "r", encoding="utf-8") as handle:
                snapshot = json.load(handle)
            base = snapshot["base_seq"]
            load_payload(state, snapshot["state"])
        self.seq = base
        good_end = 0
        with open(self.path, "rb") as handle:
            offset = 0
            for line in handle:
                size = len(line)
                stripped = line.strip()
                if not stripped:
                    offset += size
                    good_end = offset
                    continue
                try:
                    event = json.loads(stripped)
                    seq = event["seq"]
                    if not isinstance(seq, int):
                        raise ValueError("bad sequence")
                    if seq <= self.seq:
                        offset += size
                        good_end = offset
                        continue
                    if seq != self.seq + 1:
                        raise ValueError("sequence gap")
                    self.seq = seq
                    for op, data in event["m"]:
                        _apply_op(state, op, data)
                    idem = event.get("idem")
                    if idem is not None:
                        state.idempotency[(idem["scope"], idem["key"])] = {
                            "path": idem["path"], "hash": idem["hash"],
                            "status": idem["status"], "body": idem["body"]}
                except (ValueError, KeyError, TypeError):
                    break
                offset += size
                good_end = offset
        if good_end:
            with open(self.path, "r+b") as handle:
                handle.truncate(good_end)
                handle.flush()
                os.fsync(handle.fileno())
        self.offset = good_end


def _apply_op(state: State, op: str, data: dict):
    if op == "release":
        state.apply_release(data["ecosystem"], data["package"], data["version"],
                            requires=data.get("requires", []))
    elif op == "advise":
        wire = data["advisory"]
        ranges = []
        for one in wire["ranges"]:
            introduced = (None if one["introduced"] is None
                          else vv.order(wire["ecosystem"], one["introduced"]))
            fixed = (None if one["fixed"] is None
                     else vv.order(wire["ecosystem"], one["fixed"]))
            ranges.append({"introduced": one["introduced"], "fixed": one["fixed"],
                           "_intro": introduced, "_fixed": fixed})
        state.apply_advisory({
            "advisory_id": wire["advisory_id"], "ecosystem": wire["ecosystem"],
            "package": wire["package"], "ranges": ranges,
            "ranges_echo": wire["ranges_echo"], "severity": wire["severity"],
            "likelihood": wire["likelihood"], "published_day": wire["published_day"],
            "exploited_day": wire["exploited_day"],
            "amended_day": wire.get("amended_day"),
            "withdrawn_day": wire.get("withdrawn_day")})
        state._open_for_advisory(wire["advisory_id"], data["day"])
    elif op == "exploited":
        state.apply_exploited(data["advisory_id"], data["day"],
                              data.get("since"))
    elif op == "amend":
        state.apply_amendment(data["advisory_id"], data["day"], data["seq"],
                              data.get("ranges"), data.get("severity"))
    elif op == "withdraw":
        state.apply_withdrawal(data["advisory_id"], data["day"], data["seq"])
    elif op == "acceptance":
        state.apply_acceptance(data["deployment_id"], data["advisory_id"],
                               data["from"], data["until"], data["day"])
    elif op == "scan":
        state.apply_scan(data["deployment_id"], data["day"], data["packages"])
    elif op == "change":
        state.apply_change(data["deployment_id"], data["day"], data["criticality"],
                           data["windows"])
    elif op == "rotate":
        state.apply_rotation(data["scope"], data["token"])
    elif op == "plan":
        state.apply_plan(data["day"], data["slots"], data["upgrades"])
    elif op == "yank":
        state.apply_yank(data["ecosystem"], data["package"], data["version"], data["day"])
    elif op == "freeze":
        state.apply_freeze(data["deployment_id"], data["from"], data["until"], data["day"])
    else:
        raise ValueError(f"unknown journal op {op}")
    state.watermark = max(state.watermark, data["day"])


def attach(state: State, state_dir: str):
    journal = Journal(state_dir)
    journal.replay(state)
    journal._state = state
    state.journal = journal

    def hook(events):
        mutations = [(op, data) for op, data in events if op != "idem"]
        idem = next((data for op, data in events if op == "idem"), None)
        journal.append(mutations, idem)

    state.journal_hook = hook


def snapshot_and_truncate(state: State):
    journal = getattr(state, "journal", None)
    if journal is not None:
        journal.snapshot(state)


# ---- export / import ----------------------------------------------------------------------

def export_document(state: State) -> dict:
    payload = state_payload(state)
    body = json.dumps(payload, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True).encode("utf-8")
    return {"marker": MARKER, "version": FORMAT_VERSION,
            "checksum": hashlib.sha256(body).hexdigest(), "state": payload}


def _stage1_to_stage2(payload: dict) -> dict:
    """Convert a Stage-1 payload to the Stage-2 shape without changing responses."""
    deployments = {}
    for deployment_id, row in payload["deployments"].items():
        running = None
        if row["running"] is not None:
            running = [{"ecosystem": "plain", "package": package, "version": version}
                       for package, version in row["running"].items()]
        deployments[deployment_id] = {
            "deployment_id": row["deployment_id"], "team_id": row["team_id"],
            "settings": row["settings"], "running": running,
            "last_scan_day": row["last_scan_day"]}
    releases = []
    for package, versions in payload["releases"].items():
        releases.append({"ecosystem": "plain", "package": package, "versions": versions})
    advisories = {}
    for advisory_id, row in payload["advisories"].items():
        ranges = row.get("ranges_echo", row["ranges"])
        advisories[advisory_id] = {
            "advisory_id": row["advisory_id"], "ecosystem": "plain",
            "package": row["package"], "ranges": ranges,
            "severity": row["severity"], "likelihood": row["likelihood"],
            "published_day": row["published_day"],
            "exploited_day": row["exploited_day"]}
    plans = []
    for day, plan in payload["plans"]:
        upgrades = [{"deployment_id": one["deployment_id"], "ecosystem": "plain",
                     "package": one["package"], "version": one["version"]}
                    for one in plan["upgrades"]]
        plans.append([day, {"day": plan["day"], "slots": plan["slots"],
                            "upgrades": upgrades}])
    return {
        "watermark": payload["watermark"], "teams": payload["teams"],
        "deployments": deployments, "releases": releases, "advisories": advisories,
        "exposures": payload["exposures"], "plans": plans,
        "idempotency": payload["idempotency"], "tokens_held": payload["tokens_held"],
        "caller_tokens": payload["caller_tokens"], "yanks": [], "freezes": [],
    }


def validate_import_document(document) -> State:
    """Validate and load either a Stage-2 export or a Stage-1 export."""
    if not isinstance(document, dict):
        raise vd.Invalid("the import document must be an object")
    extra = set(document) - {"marker", "version", "checksum", "state"}
    if extra:
        raise vd.Invalid(f"unknown field(s): {sorted(extra)}")
    marker = document.get("marker")
    version = document.get("version")
    if marker == MARKER and version == FORMAT_VERSION:
        stage = 4
    elif marker == STAGE3_MARKER and version == STAGE3_FORMAT_VERSION:
        stage = 3
    elif marker == STAGE2_MARKER and version == STAGE2_FORMAT_VERSION:
        stage = 2
    elif marker == STAGE1_MARKER and version == STAGE1_FORMAT_VERSION:
        stage = 1
    else:
        raise vd.Invalid("not a document this service produced")
    payload = document.get("state")
    if not isinstance(payload, dict):
        raise vd.Invalid("state must be an object")
    try:
        body = json.dumps(payload, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=True).encode("utf-8")
    except (ValueError, TypeError) as exc:
        raise vd.Invalid(f"state is not serializable: {exc}") from exc
    checksum = document.get("checksum")
    if not isinstance(checksum, str) or hashlib.sha256(body).hexdigest() != checksum:
        raise vd.Invalid("checksum mismatch")
    if stage == 1:
        payload = _stage1_to_stage2(payload)
    state = State.__new__(State)
    state.lock = threading.RLock()
    try:
        load_payload(state, payload)
    except vd.Invalid as invalid:
        raise vd.Invalid(f"invalid state: {invalid.message}") from invalid
    except (ValueError, KeyError, TypeError) as exc:
        raise vd.Invalid(f"invalid state: {exc}") from exc
    # A stage-1/stage-2 import carries no requirements: every release requires
    # nothing, ecosystems are preserved, and the quarter continues from the
    # document's watermark, which becomes the as_of floor.
    if stage < 3:
        state.release_requires = {}
        state._as_of_floor = state.watermark
    return state
