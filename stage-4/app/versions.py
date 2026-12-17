"""Ecosystem-aware version grammars and total orders (stage 2, Versions).

A version belongs to one ecosystem.  Each ecosystem has its own syntax and its
own order; ``order`` returns a tuple whose equality and ordering implement the
spec exactly.  The implementation intentionally mirrors the challenge's
``world_2.py`` reference so alternate spellings of one version compare equal.
"""
from __future__ import annotations

import functools
import re

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
MAX_VERSION_LENGTH = 64

_NUMBER = r"(?:0|[1-9][0-9]{0,8})"
_PLAIN = re.compile(rf"({_NUMBER})\.({_NUMBER})\.({_NUMBER})")
_WREN = re.compile(
    rf"({_NUMBER})\.({_NUMBER})\.({_NUMBER})"
    rf"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    rf"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?")
_HERON = re.compile(
    rf"(?:({_NUMBER})!)?({_NUMBER}(?:\.{_NUMBER}){{0,4}})"
    rf"(?:(a|b|rc)({_NUMBER})|\.(post|dev)({_NUMBER}))?")
_CRANE = re.compile(
    rf"(?:({_NUMBER}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?")

_HERON_SUFFIX_RANK = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}
_CRANE_END = ((0,), 0)


class VersionError(ValueError):
    """Text that is not a valid version in the requested ecosystem."""


def _plain(text: str) -> tuple:
    found = _PLAIN.fullmatch(text)
    if not found:
        raise VersionError(f"not a plain version: {text!r}")
    return tuple(int(part) for part in found.groups())


def _wren(text: str) -> tuple:
    found = _WREN.fullmatch(text)
    if not found:
        raise VersionError(f"not a wren version: {text!r}")
    core = tuple(int(part) for part in found.groups()[:3])
    prerelease = found.group(4)
    if prerelease is None:
        return core, 1, ()
    identifiers = []
    for identifier in prerelease.split("."):
        if identifier.isdigit():
            # Numeric pre-release identifiers are numbers: no leading zero and
            # at most nine digits.
            if not re.fullmatch(_NUMBER, identifier):
                raise VersionError(f"not a wren version: {text!r}")
            identifiers.append((1, int(identifier)))
        else:
            identifiers.append((0, identifier))
    return core, 0, tuple(identifiers)


def _heron(text: str) -> tuple:
    found = _HERON.fullmatch(text)
    if not found:
        raise VersionError(f"not a heron version: {text!r}")
    epoch, release, pre, pre_number, other, other_number = found.groups()
    numbers = [int(part) for part in release.split(".")]
    while numbers and numbers[-1] == 0:
        numbers.pop()
    kind, number = (pre, pre_number) if pre else (other, other_number)
    return int(epoch or 0), tuple(numbers), _HERON_SUFFIX_RANK[kind], int(number or 0)


def _crane_weight(character: str) -> int:
    # crane: '~' < end of run < letters < '.' < '+'.
    return {"~": -1, ".": 300, "+": 301}.get(character, ord(character))


def _crane_part(text: str) -> tuple:
    runs = []
    for letters, digits in re.findall(r"([^0-9]*)([0-9]*)", text):
        if not letters and not digits:
            continue
        runs.append(((*map(_crane_weight, letters), 0), int(digits or 0)))
    runs.append(_CRANE_END)
    return tuple(runs)


def _crane(text: str) -> tuple:
    found = _CRANE.fullmatch(text)
    if not found or re.search(r"[0-9]{10}", text):
        raise VersionError(f"not a crane version: {text!r}")
    epoch, upstream, revision = found.groups()
    return int(epoch or 0), _crane_part(upstream), _crane_part(revision or "0")


_ORDERS = {
    "plain": _plain,
    "wren": _wren,
    "heron": _heron,
    "crane": _crane,
}


@functools.lru_cache(maxsize=32768)
def order(ecosystem: str, text: str) -> tuple:
    """Return the comparable form of ``text`` in ``ecosystem``.

    Raises ``VersionError`` for an unknown ecosystem, non-ASCII or overly long
    text, or text outside the ecosystem's grammar.
    """
    parser = _ORDERS.get(ecosystem)
    if parser is None or not isinstance(text, str) or not text.isascii() \
            or len(text) > MAX_VERSION_LENGTH:
        raise VersionError(f"not a {ecosystem} version: {text!r}")
    return parser(text)


def same(ecosystem: str, left: str, right: str) -> bool:
    """Whether two spellings name the same version."""
    return order(ecosystem, left) == order(ecosystem, right)


def older(ecosystem: str, left: str, right: str) -> bool:
    """Whether ``left`` is strictly older than ``right``."""
    return order(ecosystem, left) < order(ecosystem, right)


def inside(ecosystem: str, version: str, ranges: list) -> bool:
    """Whether ``version`` is inside any advisory range in this ecosystem."""
    at = order(ecosystem, version)
    for one in ranges:
        introduced = one.get("_intro")
        fixed = one.get("_fixed")
        if ((introduced is None or at >= introduced)
                and (fixed is None or at < fixed)):
            return True
    return False
