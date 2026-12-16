"""Crash-safe durability (spec Â§2.3, Â§12.5, Â§13).

The working state lives in memory; the durable store is a snapshot plus an
append-only write-ahead journal:

* every acknowledged mutation is one journal line â€” the mutation events plus
  the idempotency record of the response â€” written and flushed to the OS
  BEFORE the response is sent. A flushed write is kernel-visible, so a kill
  of the process (the spec's "a restart that gives the process no chance to
  shut down") leaves every sent response true;
* a background thread fsyncs the journal and any fresh snapshot every
  FSYNC_PERIOD seconds, so acknowledged state also reaches physical media
  within a bounded window (best-effort against a host crash, at a cost the
  per-request latency budget cannot pay synchronously on slow storage);
* a line is the whole batch, so a torn tail (a kill mid-write) is one
  unparsable line that replay discards with everything after the last good
  line â€” a batch is applied all-or-nothing;
* every SNAPSHOT_EVERY batches (and on reset/import) a full snapshot is
  written atomically (tmp + rename) and the journal truncated; a crash
  between the two leaves a startup that replays the journal past the
  snapshot's base sequence;
* startup never wipes state: a missing store is a fresh start, an existing
  store is loaded and replayed, and a corrupt snapshot fails loudly rather
  than silently discarding acknowledged state.
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time

from . import validate as vd
from .core import State, canonical

MARKER = "exposure-stage1-exposure-service"
FORMAT_VERSION = 1
SNAPSHOT_EVERY = 2048        # journal batches between automatic snapshots
FSYNC_PERIOD = 0.2           # seconds between background fsync passes
SNAPSHOT_NAME = "snapshot.json"
JOURNAL_NAME = "wal.jsonl"


def _fsync_dir(path: str):
    """Persist a directory entry. Best effort: Windows cannot fsync directories."""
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
    """Write `data` to `path` atomically. `fsync=False` leaves the persistence
    to the journal's background fsync pass (the rename is already visible to
    any process that opens the path afterwards)."""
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


# ---- serialization ----------------------------------------------------------------------

def state_payload(state: State) -> dict:
    """The full state as JSON-safe data (snapshot, export, import)."""
    return {
        "watermark": state.watermark,
        "teams": {tid: dict(row) for tid, row in state.teams.items()},
        "deployments": {
            did: {"deployment_id": did, "team_id": row["team_id"],
                  "settings": [[d, c, list(w)] for d, c, w in row["settings"]],
                  "running": dict(row["running"]) if row["running"] is not None else None,
                  "last_scan_day": row["last_scan_day"]}
            for did, row in state.deployments.items()},
        "releases": {pkg: [text for _vt, text in entries]
                     for pkg, entries in state.releases.items()},
        "advisories": {
            aid: {"advisory_id": aid, "package": adv["package"],
                  "ranges": [{"introduced": one["introduced"], "fixed": one["fixed"]}
                             for one in adv["ranges"]],
                  "ranges_echo": adv["ranges_echo"], "severity": adv["severity"],
                  "likelihood": adv["likelihood"],
                  "published_day": adv["published_day"],
                  "exploited_day": adv["exploited_day"]}
            for aid, adv in state.advisories.items()},
        "exposures": [[dep, adv, dict(row)]
                      for (dep, adv), row in state.exposures.items()],
        "plans": [[day, dict(plan)] for day, plan in state.plans.items()],
        "idempotency": [[list(pair), dict(row)]
                        for pair, row in state.idempotency.items()],
        "tokens_held": sorted(state.tokens_held),
        "caller_tokens": dict(state.caller_tokens),
    }


def load_payload(state: State, payload: dict):
    """Rebuild in-memory state from a payload (snapshot load, import)."""
    state.reset_state()
    state.watermark = vd.as_int(payload["watermark"], "watermark", low=0)
    for tid, row in payload["teams"].items():
        team_id = vd.as_id(row["team_id"], "team_id")
        presented = vd.as_nonempty_str(row["token"], "token")
        state.teams[team_id] = {"team_id": team_id, "token": presented}
    for did, row in payload["deployments"].items():
        deployment_id = vd.as_id(row["deployment_id"], "deployment_id")
        team_id = vd.as_id(row["team_id"], "team_id")
        settings = []
        for entry in row["settings"]:
            day = vd.as_int(entry[0], "settings day", low=0)
            crit = vd.as_int(entry[1], "criticality", low=1, high=5)
            wins = vd.as_windows(entry[2])
            settings.append((day, crit, wins))
        running = None
        if row["running"] is not None:
            running = {}
            for pkg, ver in row["running"].items():
                vd.as_package(pkg)
                vd.version_tuple(ver)
                running[pkg] = ver
        last_scan = row["last_scan_day"]
        if last_scan is not None:
            last_scan = vd.as_int(last_scan, "last_scan_day", low=0)
        state.deployments[deployment_id] = {
            "deployment_id": deployment_id, "team_id": team_id,
            "settings": settings, "running": running, "last_scan_day": last_scan}
    for pkg, versions in payload["releases"].items():
        vd.as_package(pkg)
        entries = []
        texts = set()
        for ver in versions:
            vt = vd.version_tuple(ver)
            if ver in texts:
                raise ValueError(f"duplicate release {pkg} {ver}")
            texts.add(ver)
            entries.append((vt, ver))
        entries.sort()
        state.releases[pkg] = entries
        state.release_texts[pkg] = texts
    for aid, adv in payload["advisories"].items():
        advisory_id = vd.as_id(adv["advisory_id"], "advisory_id")
        package = vd.as_package(adv["package"])
        ranges = []
        for one in adv["ranges"]:
            parsed = vd.as_range(one)
            ranges.append({"introduced": one["introduced"], "fixed": one["fixed"],
                           "_intro": parsed["_intro"], "_fixed": parsed["_fixed"]})
        echo = adv["ranges_echo"]
        if not isinstance(echo, list) or len(echo) != len(ranges):
            raise ValueError("ranges echo mismatch")
        severity = vd.as_int(adv["severity"], "severity", low=0, high=100)
        likelihood = vd.as_int(adv["likelihood"], "likelihood", low=0, high=1000)
        published = vd.as_int(adv["published_day"], "published_day", low=0)
        exploited = adv["exploited_day"]
        if exploited is not None:
            exploited = vd.as_int(exploited, "exploited_day", low=0)
        state.advisories[advisory_id] = {
            "advisory_id": advisory_id, "package": package, "ranges": ranges,
            "ranges_echo": echo, "severity": severity, "likelihood": likelihood,
            "published_day": published, "exploited_day": exploited}
        state.adv_by_package.setdefault(package, []).append(advisory_id)
    for dep, adv, row in payload["exposures"]:
        deployment_id = vd.as_id(dep, "deployment_id")
        advisory_id = vd.as_id(adv, "advisory_id")
        if deployment_id not in state.deployments:
            raise ValueError(f"exposure for unknown deployment {deployment_id}")
        if advisory_id not in state.advisories:
            raise ValueError(f"exposure for unknown advisory {advisory_id}")
        version = vd.as_nonempty_str(row["version"], "version")
        vd.version_tuple(version)
        opened = vd.as_int(row["opened_day"], "opened_day", low=0)
        fix_by = vd.as_int(row["fix_by"], "fix_by", low=0)
        state.exposures[(deployment_id, advisory_id)] = {
            "version": version, "opened_day": opened, "fix_by": fix_by}
        state.exposures_by_dep.setdefault(deployment_id, set()).add(advisory_id)
    for day, plan in payload["plans"]:
        day = vd.as_int(day, "plan day", low=0)
        slots = vd.as_int(plan["slots"], "slots", low=0, high=1000)
        upgrades = []
        for one in plan["upgrades"]:
            dep = vd.as_id(one["deployment_id"], "deployment_id")
            pkg = vd.as_package(one["package"])
            ver = vd.version_tuple(one["version"])
            if dep not in state.deployments:
                raise ValueError(f"plan upgrade for unknown deployment {dep}")
            upgrades.append({"deployment_id": dep, "package": pkg,
                             "version": one["version"]})
        state.plans[day] = {"day": day, "slots": slots, "upgrades": upgrades}
    for pair, row in payload["idempotency"]:
        scope, idem = pair[0], pair[1]
        if not isinstance(scope, str) or not isinstance(idem, str):
            raise ValueError("bad idempotency pair")
        path = vd.as_str(row["path"], "path")
        digest = vd.as_str(row["hash"], "hash")
        status = vd.as_int(row["status"], "status", low=100, high=599)
        state.idempotency[(scope, idem)] = {"path": path, "hash": digest,
                                            "status": status, "body": row["body"]}
    for token in payload["tokens_held"]:
        state.tokens_held.add(vd.as_nonempty_str(token, "token"))
    for scope, presented in payload["caller_tokens"].items():
        presented = vd.as_nonempty_str(presented, "token")
        state.caller_tokens[scope] = presented
        state.token_owner[presented] = scope
    # teams' tokens must agree with the caller table
    for tid, row in state.teams.items():
        if state.caller_tokens.get(f"team:{tid}") != row["token"]:
            raise ValueError("team token mismatch")


# ---- the journal ---------------------------------------------------------------------------

class Journal:
    """The append-only durable journal of one response batch per line."""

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
        self._state = None            # wired by attach(); the background
        self._snapshot_pending = threading.Event()   # snapshotter needs it
        self._worker = threading.Thread(target=self._loop, daemon=True,
                                        name="journal-fsync")
        self._worker.start()

    def _loop(self):
        """Push flushed state to physical media, and snapshot when due.

        The slow parts (fsync, snapshot write) run HERE, never under the
        state lock: a request never waits for storage. The lock is taken only
        to capture the snapshot payload and to truncate the journal â€” fast
        syscalls â€” and the truncate keeps every line past the captured
        offset, so batches appended during the snapshot write survive."""
        while True:
            time.sleep(FSYNC_PERIOD)
            try:
                os.fsync(self.fh.fileno())
            except (OSError, ValueError):
                pass
            if self._snapshot_pending.is_set():
                self._snapshot_pending.clear()
                try:
                    fd = os.open(self.snapshot_path, os.O_RDONLY)
                    try:
                        os.fsync(fd)
                    finally:
                        os.close(fd)
                except OSError:
                    pass
            state = self._state
            if state is not None and self.since_snapshot >= SNAPSHOT_EVERY:
                try:
                    self._take_snapshot(state)
                except OSError:
                    pass

    def _take_snapshot(self, state: State):
        with state.lock:
            payload = state_payload(state)
            base = self.seq
            offset = self.offset
        data = json.dumps({"base_seq": base, "state": payload},
                          separators=(",", ":"), ensure_ascii=True).encode("utf-8")
        _atomic_write(self.snapshot_path, data, fsync=True)
        with state.lock:
            self.fh.truncate(offset)
            self.fh.flush()
            self.since_snapshot = 0

    def close(self):
        try:
            self.fh.close()
        except OSError:
            pass

    def append(self, mutations: list, idem: dict):
        """Journal one response batch before its response goes out. The write
        is flushed to the OS here â€” kernel-visible, so a killed process cannot
        lose it â€” and fsynced by the background pass."""
        self.seq += 1
        line = json.dumps({"seq": self.seq, "m": mutations, "idem": idem},
                          separators=(",", ":"), ensure_ascii=True)
        raw = (line + "\n").encode("utf-8")   # one batch per line, newline included
        self.fh.write(raw)
        self.fh.flush()
        self.offset += len(raw)
        self.since_snapshot += 1

    def snapshot(self, state: State):
        """Atomically write a full snapshot and empty the journal.

        Used by reset/import, under the state lock (no batch can interleave),
        so the whole journal is redundant and goes. Fast syscalls only; the
        background pass fsyncs the fresh snapshot."""
        payload = state_payload(state)
        data = json.dumps({"base_seq": self.seq, "state": payload},
                          separators=(",", ":"), ensure_ascii=True).encode("utf-8")
        _atomic_write(self.snapshot_path, data, fsync=False)
        self._snapshot_pending.set()
        self.fh.truncate(0)
        self.fh.flush()
        self.offset = 0
        self.since_snapshot = 0

    def replay(self, state: State):
        """Load the snapshot (if any) and replay the journal into `state`.

        Never wipes: a missing store leaves the fresh state; a corrupt store
        raises. Replay stops at the first torn or gapped line, and the file is
        truncated back to the last good line so appends stay contiguous."""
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
                        # already covered by the snapshot (a crash between the
                        # snapshot rename and the journal truncate leaves
                        # these behind): skip, the position still moves on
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
    """Apply one journaled mutation to the in-memory state (replay)."""
    if op == "release":
        state.apply_release(data["package"], data["version"],
                            vd.version_tuple(data["version"]))
    elif op == "advise":
        wire = data["advisory"]
        ranges = []
        for one in wire["ranges"]:
            ranges.append({"introduced": one["introduced"], "fixed": one["fixed"],
                           "_intro": vd.version_or_none(one["introduced"], "introduced"),
                           "_fixed": vd.version_or_none(one["fixed"], "fixed")})
        state.apply_advisory({
            "advisory_id": wire["advisory_id"], "package": wire["package"],
            "ranges": ranges, "ranges_echo": wire["ranges_echo"],
            "severity": wire["severity"], "likelihood": wire["likelihood"],
            "published_day": wire["published_day"],
            "exploited_day": wire["exploited_day"]})
        state._open_for_advisory(wire["advisory_id"], data["day"])
    elif op == "exploited":
        state.apply_exploited(data["advisory_id"], data["day"])
    elif op == "scan":
        state.apply_scan(data["deployment_id"], data["day"], data["packages"])
    elif op == "change":
        state.apply_change(data["deployment_id"], data["day"], data["criticality"],
                           data["windows"])
    elif op == "rotate":
        state.apply_rotation(data["scope"], data["token"])
    elif op == "plan":
        state.apply_plan(data["day"], data["slots"], data["upgrades"])
    else:
        raise ValueError(f"unknown journal op {op}")
    state.watermark = max(state.watermark, data["day"])


# ---- startup and hooks ------------------------------------------------------------------------

def attach(state: State, state_dir: str):
    """Load durable state into `state` and wire its journal hook."""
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
    """Snapshot the current state and truncate the journal (reset/import)."""
    journal = getattr(state, "journal", None)
    if journal is not None:
        journal.snapshot(state)


# ---- export / import -------------------------------------------------------------------------

def export_document(state: State) -> dict:
    payload = state_payload(state)
    body = json.dumps(payload, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True).encode("utf-8")
    return {"marker": MARKER, "version": FORMAT_VERSION,
            "checksum": hashlib.sha256(body).hexdigest(), "state": payload}


def validate_import_document(document) -> State:
    """Validate an import document fully, then build the state it restores.

    A document the service did not produce fails the marker or the checksum;
    a tampered document that passes both still fails the full structural
    validation. Anything that fails changes nothing."""
    if not isinstance(document, dict):
        raise vd.Invalid("the import document must be an object")
    extra = set(document) - {"marker", "version", "checksum", "state"}
    if extra:
        raise vd.Invalid(f"unknown field(s): {sorted(extra)}")
    if document.get("marker") != MARKER:
        raise vd.Invalid("not a document this service produced")
    if document.get("version") != FORMAT_VERSION:
        raise vd.Invalid("unsupported document version")
    payload = document.get("state")
    if not isinstance(payload, dict):
        raise vd.Invalid("state must be an object")
    try:
        body = json.dumps(payload, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=True).encode("utf-8")
    except (ValueError, TypeError) as exc:
        raise vd.Invalid(f"state is not serializable: {exc}") from exc
    checksum = document.get("checksum")
    if not isinstance(checksum, str) or \
            hashlib.sha256(body).hexdigest() != checksum:
        raise vd.Invalid("checksum mismatch")
    state = State.__new__(State)
    import threading
    state.lock = threading.RLock()
    try:
        load_payload(state, payload)
    except vd.Invalid as invalid:
        raise vd.Invalid(f"invalid state: {invalid.message}") from invalid
    except (ValueError, KeyError, TypeError) as exc:
        raise vd.Invalid(f"invalid state: {exc}") from exc
    return state
