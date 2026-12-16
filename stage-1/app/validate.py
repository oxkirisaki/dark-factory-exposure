"""Strict JSON parsing and schema validation (spec §3, §4, §8, §12).

Every value the spec names is checked here: exact types (a JSON boolean is
never an integer, a JSON float is never an integer), exact ranges, exact
field sets (an object with a field not named for it is invalid, at every
nesting level), and repeated JSON keys anywhere in the body (spec §12).
"""
from __future__ import annotations

import json
import re

VERSION_RE = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")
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
    """A JSON object repeated a key anywhere in the body (spec §12)."""


def _pairs_hook(pairs: list) -> dict:
    """object_pairs_hook that rejects a repeated key at any nesting level."""
    seen = set()
    for name, _ in pairs:
        if name in seen:
            raise DuplicateKey(f"repeated key: {name}")
        seen.add(name)
    return dict(pairs)


def parse_body(raw: bytes | str) -> object:
    """Parse a JSON request body, rejecting repeated keys and malformed text."""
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
    """A JSON integer within [low, high]; booleans and floats are not integers."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise Invalid(f"{field} must be an integer")
    if low is not None and value < low:
        raise Invalid(f"{field} must be >= {low}")
    if high is not None and value > high:
        raise Invalid(f"{field} must be <= {high}")
    return value


def as_day(value: object, field: str = "day") -> int:
    """A day: a JSON integer 0 or more (spec §3)."""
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


def version_tuple(text: object, field: str = "version") -> tuple:
    """A version as comparable numbers (spec §3); invalid text raises."""
    if not isinstance(text, str):
        raise Invalid(f"{field} must be a version string")
    found = VERSION_RE.fullmatch(text)
    if not found:
        raise Invalid(f"{field} is not a valid version: {text!r}")
    return (int(found.group(1)), int(found.group(2)), int(found.group(3)))


def version_or_none(value: object, field: str) -> tuple | None:
    if value is None:
        return None
    return version_tuple(value, field)


# ---- composite checks ------------------------------------------------------------------

RANGE_FIELDS = {"introduced", "fixed"}


def as_range(value: object, field: str = "range") -> dict:
    """A range object (spec §3): introduced/fixed, each a version or null."""
    if not isinstance(value, dict):
        raise Invalid(f"{field} must be an object")
    extra = set(value) - RANGE_FIELDS
    if extra:
        raise Invalid(f"{field} has unknown field(s): {sorted(extra)}")
    if "introduced" not in value or "fixed" not in value:
        raise Invalid(f"{field} must name introduced and fixed")
    introduced = version_or_none(value["introduced"], f"{field}.introduced")
    fixed = version_or_none(value["fixed"], f"{field}.fixed")
    if introduced is not None and fixed is not None and not introduced < fixed:
        raise Invalid(f"{field}.introduced must be older than {field}.fixed")
    return {"introduced": value["introduced"], "fixed": value["fixed"],
            "_intro": introduced, "_fixed": fixed}


def as_ranges(value: object) -> list:
    """1..10 range objects (spec §7)."""
    if not isinstance(value, list):
        raise Invalid("ranges must be a list")
    if not 1 <= len(value) <= 10:
        raise Invalid("ranges must hold 1 to 10 ranges")
    return [as_range(one, f"ranges[{i}]") for i, one in enumerate(value)]


def as_windows(value: object, field: str = "windows") -> list:
    """A non-empty list of distinct integers 0..6 (spec §4, §8)."""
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
    """An object naming only `allowed` fields and every `required` one."""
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
    """The Idempotency-Key header value: 1..200 characters (spec §12)."""
    if not isinstance(value, str):
        raise Invalid("Idempotency-Key must be a string")
    if not IDEMPOTENCY_KEY_MIN <= len(value) <= IDEMPOTENCY_KEY_MAX:
        raise Invalid("Idempotency-Key must be 1 to 200 characters")
    return value


def as_query_int(value, field: str, low: int, high: int) -> int:
    """An integer query parameter within [low, high]; anything else is invalid.

    HTTP query values arrive as strings; an in-process caller may pass an int.
    """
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
    """An `after` cursor: exactly two ids joined by `/` (spec §9); not existence-checked."""
    if not isinstance(value, str):
        raise Invalid("after must be a string")
    parts = value.split("/")
    if len(parts) != 2 or not parts[0] or not parts[1]:
        raise Invalid("after must be two ids joined by /")
    if not ID_RE.fullmatch(parts[0]) or not ID_RE.fullmatch(parts[1]):
        raise Invalid("after must be two ids joined by /")
    return (parts[0], parts[1])
