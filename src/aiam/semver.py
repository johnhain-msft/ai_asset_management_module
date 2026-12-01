"""Minimal semantic-version parsing and comparison (MAJOR.MINOR.PATCH[-PRERELEASE])."""

from __future__ import annotations

import re
from functools import total_ordering

_RX = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z.-]+))?$")


@total_ordering
class Version:
    def __init__(self, major: int, minor: int, patch: int, pre: str | None = None):
        self.major, self.minor, self.patch, self.pre = major, minor, patch, pre

    def _key(self):
        # A pre-release sorts before the matching release.
        pre_key: tuple = (1,) if self.pre is None else (0, *(
            (0, int(p), "") if p.isdigit() else (1, 0, p) for p in self.pre.split(".")
        ))
        return (self.major, self.minor, self.patch, pre_key)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Version) and self._key() == other._key()

    def __lt__(self, other: "Version") -> bool:
        return self._key() < other._key()

    def __hash__(self) -> int:
        return hash(self._key())

    def __str__(self) -> str:
        return f"{self.major}.{self.minor}.{self.patch}" + (f"-{self.pre}" if self.pre else "")

    def bump(self, part: str) -> "Version":
        if part == "major":
            return Version(self.major + 1, 0, 0)
        if part == "minor":
            return Version(self.major, self.minor + 1, 0)
        if part == "patch":
            return Version(self.major, self.minor, self.patch + 1)
        raise ValueError(f"unknown part {part!r}")


def parse(text: str) -> Version:
    m = _RX.match(text.strip())
    if not m:
        raise ValueError(f"not a semantic version: {text!r}")
    return Version(int(m.group(1)), int(m.group(2)), int(m.group(3)), m.group(4))
