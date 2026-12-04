# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Match a version against a Maven version range, as Maven 3.9 does.

A parent may name its version as a range, and Maven then uses the POM
at relativePath when its version lies in that range. This follows
maven-artifact's VersionRange, Restriction and ComparableVersion.
"""

from __future__ import annotations

from itertools import zip_longest
from typing import TypeAlias, TypeVar

# An int, a qualifier, or a nested list after a '-' or digit change.
Item: TypeAlias = "int | str | list[Item]"

QUALIFIERS = ("alpha", "beta", "milestone", "rc", "snapshot", "", "sp")
ALIASES = {"ga": "", "final": "", "release": "", "cr": "rc"}
SHORT = {"a": "alpha", "b": "beta", "m": "milestone"}
RELEASE = str(QUALIFIERS.index(""))
Ordered = TypeVar("Ordered", int, str)


def sign(left: Ordered, right: Ordered) -> int:
    """Compare two strings or two ints: -1, 0 or 1."""
    return (left > right) - (left < right)


def qualifier(value: str, followed_by_digit: bool) -> str:
    """Name a qualifier as Maven does: a1 is alpha-1, ga is a release."""
    if followed_by_digit and len(value) == 1:
        value = SHORT.get(value, value)
    return ALIASES.get(value, value)


def rank(value: str) -> str:
    """Order known qualifiers first, then the rest by name."""
    if value in QUALIFIERS:
        return str(QUALIFIERS.index(value))
    return f"{len(QUALIFIERS)}-{value}"


def is_null(item: Item) -> bool:
    """Whether ``item`` adds nothing to a version: 0, a release, []."""
    if isinstance(item, int):
        return item == 0
    if isinstance(item, str):
        return rank(item) == RELEASE
    return not item


def compare(left: Item, right: Item | None) -> int:
    """Compare two parsed items; None stands for a missing one."""
    if isinstance(left, int):
        if right is None:
            return int(left != 0)
        return sign(left, right) if isinstance(right, int) else 1
    if isinstance(left, str):
        if right is None:
            return sign(rank(left), RELEASE)
        return sign(rank(left), rank(right)) if isinstance(right, str) else -1
    if right is None:
        return next((r for r in (compare(i, None) for i in left) if r), 0)
    if not isinstance(right, list):
        return -1 if isinstance(right, int) else 1
    for mine, theirs in zip_longest(left, right):
        result = -compare(theirs, None) if mine is None else compare(mine, theirs)
        if result:
            return result
    return 0


def parse(version: str) -> list[Item]:
    """Split ``version`` into the items ComparableVersion compares."""
    version = version.lower()
    items: list[Item] = []
    stack = [items]
    current = items
    digits = False
    start = 0

    def nest() -> None:
        nonlocal current
        inner: list[Item] = []
        current.append(inner)
        stack.append(inner)
        current = inner

    def item(numeric: bool, text: str) -> Item:
        return int(text) if numeric else qualifier(text, False)

    for index, char in enumerate(version):
        if char in ".-":
            current.append(0 if index == start else item(digits, version[start:index]))
            start = index + 1
            if char == "-":
                nest()
        elif char.isdecimal():
            if not digits and index > start:
                # 1.0.0.X1 < 1.0.0-X2: a qualifier before a digit nests.
                if current:
                    nest()
                current.append(qualifier(version[start:index], True))
                start = index
                nest()
            digits = True
        else:
            if digits and index > start:
                current.append(item(True, version[start:index]))
                start = index
                nest()
            digits = False
    if len(version) > start:
        if not digits and current:
            nest()
        current.append(item(digits, version[start:]))
    # Drop trailing nulls, looking past nested lists: 1.0-a1 is 1-a1.
    for found in reversed(stack):
        for index in range(len(found) - 1, -1, -1):
            if is_null(found[index]):
                del found[index]
            elif not isinstance(found[index], list):
                break
    return items


def contains(spec: str, version: str) -> bool:
    """Whether ``version`` lies in the range ``spec``.

    A plain version or a range Maven rejects contains nothing, as a
    parent then resolves from a repository.
    """
    target = parse(version)
    restrictions: list[tuple[list[Item] | None, bool, list[Item] | None, bool]] = []
    previous: list[Item] | None = None
    rest = spec
    while rest.startswith(("[", "(")):
        ends = [index for index in (rest.find(")"), rest.find("]")) if index >= 0]
        if not ends:
            return False
        end = min(ends)
        lower_inclusive, upper_inclusive = rest[0] == "[", rest[end] == "]"
        bounds = rest[1:end].strip()
        lower: list[Item] | None
        upper: list[Item] | None
        if "," not in bounds:
            if not (lower_inclusive and upper_inclusive):
                return False
            lower = upper = parse(bounds)
        else:
            low, high = (bound.strip() for bound in bounds.split(",", 1))
            lower = parse(low) if low else None
            upper = parse(high) if high else None
            if lower is not None and upper is not None:
                order = compare(upper, lower)
                if order < 0 or (
                    order == 0 and not (lower_inclusive and upper_inclusive)
                ):
                    return False
        if previous is not None and (lower is None or compare(lower, previous) < 0):
            return False
        restrictions.append((lower, lower_inclusive, upper, upper_inclusive))
        previous = upper
        rest = rest[end + 1 :].strip()
        if rest.startswith(","):
            rest = rest[1:].strip()
    if rest or not restrictions:
        return False
    return any(
        (lower is None or compare(lower, target) < int(lower_inclusive))
        and (upper is None or compare(upper, target) > -int(upper_inclusive))
        for lower, lower_inclusive, upper, upper_inclusive in restrictions
    )
