"""Strict JSON parsing and schema validation (stage 1 §3/§4/§8/§12 plus stage 2).

Every value the specs name is checked here: exact types (a JSON boolean is
never an integer, a JSON float is never an integer), exact ranges, exact field
sets at every nesting level, repeated JSON keys, and ecosystem-specific
version grammars.
"""
from __future__ import annotations

import json
import re

from . import versions as vv

PACKAGE_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
INT_RE = re.compile(r"[0-9]{1,18}")

IDEMPOTENCY_KEY_MIN = 1
IDEMPOTENCY_KEY_MAX = 200


class Invalid(ValueError):
    """A request value that fails the spec's schema; always answers 422."""

    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


class DuplicateKey(Invalid):
    """A JSON object repeated a key anywhere in the body."""


def _pairs_hook(pairs: list) -> dict:
    seen = set()
    for name, _ in pairs:
        if name in seen:
            raise DuplicateKey(f"repeated key: {name}")
        seen.add(name)
    return dict(pairs)


def parse_body(raw: bytes | str) -> object:
    """Parse JSON, rejecting repeated keys at every nesting level."""
    try:
        if isinstance(raw, bytes):
            text = raw.decode("utf-8")
        else:
            text = raw
        return json.loads(text, object_pairs_hook=_pairs_hook)
    except DuplicateKey:
        raise
    except (ValueError, UnicodeDecodeError) as exc:
        raise Invalid(f"malformed JSON body: {exc}") from exc


# ---- scalar checks ---------------------------------------------------------------------

def as_int(value: object, field: str, low: int | None = None,
           high: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise Invalid(f"{field} must be an integer")
    if low is not None and value < low:
        raise Invalid(f"{field} must be >= {low}")
    if high is not None and value > high:
        raise Invalid(f"{field} must be <= {high}")
    return value


def as_day(value: object, field: str = "day") -> int:
    return as_int(value, field, low=0)


def as_str(value: object, field: str) -> str:
    if not isinstance(value, str):
        raise Invalid(f"{field} must be a string")
    return value


def as_nonempty_str(value: object, field: str) -> str:
    text = as_str(value, field)
    if not text:
        raise Invalid(f"{field} must not be empty")
    return text


def as_package(value: object, field: str = "package") -> str:
    text = as_str(value, field)
    if not PACKAGE_RE.fullmatch(text):
        raise Invalid(f"{field} is not a valid package name")
    return text


def as_id(value: object, field: str) -> str:
    text = as_str(value, field)
    if not ID_RE.fullmatch(text):
        raise Invalid(f"{field} is not a valid id")
    return text


def as_ecosystem(value: object, field: str = "ecosystem") -> str:
    text = as_str(value, field)
    if text not in vv.ECOSYSTEMS:
        raise Invalid(f"{field} must be plain, wren, heron or crane")
    return text


def ecosystem_of(body: dict, field: str = "ecosystem") -> str:
    """The ecosystem named by a package-carrying body; omitted means plain.

    ``field`` is the diagnostic label for nested package entries.  The JSON
    key itself is always ``ecosystem``.
    """
    if "ecosystem" not in body:
        return "plain"
    return as_ecosystem(body["ecosystem"], field)


def version_order(ecosystem: str, text: object, field: str = "version") -> tuple:
    """A valid version's comparable order, or a validation failure."""
    if not isinstance(text, str):
        raise Invalid(f"{field} must be a version string")
    try:
        return vv.order(ecosystem, text)
    except vv.VersionError as exc:
        raise Invalid(f"{field} is not a valid {ecosystem} version: {text!r}") from exc


def version_tuple(text: object, field: str = "version") -> tuple:
    """Compatibility helper for the Stage-1 plain grammar."""
    return version_order("plain", text, field)


# ---- composite checks ------------------------------------------------------------------

RANGE_FIELDS = {"introduced", "fixed"}


def as_range(value: object, ecosystem: str, field: str = "range") -> dict:
    """A range object whose bounds are versions in the advisory's ecosystem."""
    if not isinstance(value, dict):
        raise Invalid(f"{field} must be an object")
    extra = set(value) - RANGE_FIELDS
    if extra:
        raise Invalid(f"{field} has unknown field(s): {sorted(extra)}")
    if "introduced" not in value or "fixed" not in value:
        raise Invalid(f"{field} must name introduced and fixed")
    introduced = value["introduced"]
    fixed = value["fixed"]
    introduced_order = (None if introduced is None
                        else version_order(ecosystem, introduced, f"{field}.introduced"))
    fixed_order = (None if fixed is None
                   else version_order(ecosystem, fixed, f"{field}.fixed"))
    if introduced_order is not None and fixed_order is not None \
            and not introduced_order < fixed_order:
        raise Invalid(f"{field}.introduced must be older than {field}.fixed")
    return {"introduced": introduced, "fixed": fixed,
            "_intro": introduced_order, "_fixed": fixed_order}


def as_ranges(value: object, ecosystem: str) -> list:
    if not isinstance(value, list):
        raise Invalid("ranges must be a list")
    if not 1 <= len(value) <= 10:
        raise Invalid("ranges must hold 1 to 10 ranges")
    return [as_range(one, ecosystem, f"ranges[{index}]")
            for index, one in enumerate(value)]


def as_windows(value: object, field: str = "windows") -> list:
    if not isinstance(value, list):
        raise Invalid(f"{field} must be a list")
    if not value:
        raise Invalid(f"{field} must not be empty")
    seen = set()
    for one in value:
        day = as_int(one, f"{field} entry", low=0, high=6)
        if day in seen:
            raise Invalid(f"{field} must hold distinct integers")
        seen.add(day)
    return list(value)


def as_criticality(value: object) -> int:
    return as_int(value, "criticality", low=1, high=5)


def check_object(value: object, allowed: set, required: set, field: str = "body") -> dict:
    if not isinstance(value, dict):
        raise Invalid(f"{field} must be an object")
    keys = set(value)
    extra = keys - allowed
    if extra:
        raise Invalid(f"{field} has unknown field(s): {sorted(extra)}")
    missing = required - keys
    if missing:
        raise Invalid(f"{field} is missing field(s): {sorted(missing)}")
    return value


def as_idempotency_key(value: object) -> str:
    if not isinstance(value, str):
        raise Invalid("Idempotency-Key must be a string")
    if not IDEMPOTENCY_KEY_MIN <= len(value) <= IDEMPOTENCY_KEY_MAX:
        raise Invalid("Idempotency-Key must be 1 to 200 characters")
    return value


# ---- Stage 4: amendments, withdrawals, exploited since, acceptances ----

LATE_SCAN_TOLERANCE = 14


def as_since(value: object, field: str = "since", high: int | None = None) -> int:
    """An optional `since` day: an integer from 0 to the flag's day."""
    return as_int(value, field, low=0, high=high)


def as_until(value: object, field: str = "until") -> int:
    """An `until` day: an integer at least 0."""
    return as_int(value, field, low=0)


def as_known_query(value, field: str = "known", low: int = 0, high: int = 0) -> int:
    """The `known` query parameter: an integer in [low, high]."""
    if isinstance(value, bool):
        raise Invalid(f"{field} must be an integer")
    if isinstance(value, int):
        number = value
    elif isinstance(value, str) and INT_RE.fullmatch(value):
        number = int(value)
    else:
        raise Invalid(f"{field} must be an integer")
    if number < low or number > high:
        raise Invalid(f"{field} must be between {low} and {high}")
    return number


def as_requires(value: object, ecosystem: str, own_package: str,
                field: str = "requires") -> list:
    """A release's optional ``requires``: up to 10 requirements on other packages
    of the same ecosystem, each with a range in that ecosystem's order.

    The named package need not have a release yet.  A release may not require
    itself and may name each package at most once.
    """
    if not isinstance(value, list):
        raise Invalid(f"{field} must be a list")
    if len(value) > 10:
        raise Invalid(f"{field} must hold at most 10 requirements")
    seen = set()
    result = []
    for index, one in enumerate(value):
        label = f"{field}[{index}]"
        if not isinstance(one, dict):
            raise Invalid(f"{label} must be an object")
        extra = set(one) - {"package", "range"}
        if extra:
            raise Invalid(f"{label} has unknown field(s): {sorted(extra)}")
        if "package" not in one or "range" not in one:
            raise Invalid(f"{label} must name package and range")
        req_package = as_package(one["package"], f"{label}.package")
        if req_package == own_package:
            raise Invalid(f"{label}: a release may not require itself")
        if req_package in seen:
            raise Invalid(f"{label}: duplicate requirement on {req_package!r}")
        seen.add(req_package)
        result.append({
            "package": req_package,
            "range": as_range(one["range"], ecosystem, f"{label}.range"),
        })
    return result


def as_query_int(value, field: str, low: int, high: int) -> int:
    if isinstance(value, bool):
        raise Invalid(f"{field} must be an integer")
    if isinstance(value, int):
        number = value
    elif isinstance(value, str) and INT_RE.fullmatch(value):
        number = int(value)
    else:
        raise Invalid(f"{field} must be an integer")
    if number < low or number > high:
        raise Invalid(f"{field} must be between {low} and {high}")
    return number


def as_cursor(value: str) -> tuple:
    if not isinstance(value, str):
        raise Invalid("after must be a string")
    parts = value.split("/")
    if len(parts) != 2 or not parts[0] or not parts[1]:
        raise Invalid("after must be two ids joined by /")
    if not ID_RE.fullmatch(parts[0]) or not ID_RE.fullmatch(parts[1]):
        raise Invalid("after must be two ids joined by /")
    return (parts[0], parts[1])
