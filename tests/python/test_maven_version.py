# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Unit tests for the Maven version-range port.

The expectations come from maven-artifact 3.9.16's ComparableVersion
and VersionRange. Run from the repository root:
python -m unittest discover -s tests/python -t .
"""

from __future__ import annotations

import unittest
from itertools import pairwise

from scripts.maven_version import compare, contains, parse


class MavenVersion(unittest.TestCase):
    """Versions order, and ranges match, as Maven's do."""

    def test_orders_versions_as_maven_does(self) -> None:
        """Qualifiers rank below a release, except sp; aliases are equal."""
        ascending = [
            "1-alpha1",
            "1-beta-2",
            "1-m1",
            "1-cr1",
            "1-snapshot",
            "1.0-ga",
            "1-sp",
            "1-abc",
            "1-1",
            "1.0.1",
            "1.9",
            "1.10",
        ]
        for lower, higher in pairwise(ascending):
            with self.subTest(lower=lower, higher=higher):
                self.assertEqual(compare(parse(lower), parse(higher)), -1)
        for left, right in (("1", "1.0.0"), ("1-final", "1"), ("1a1", "1-alpha-1")):
            with self.subTest(left=left, right=right):
                self.assertEqual(compare(parse(left), parse(right)), 0)

    def test_matches_ranges_as_maven_does(self) -> None:
        """A plain or malformed spec holds nothing: Maven resolves remotely."""
        for spec, version, held in (
            ("[1,2)", "1.0", True),
            ("[1,2)", "2.0-rc1", True),
            ("[1,2)", "2", False),
            ("(1,2]", "1", False),
            ("(,1.0]", "1-sp", False),
            ("[1.0]", "1", True),
            ("[1,2),[3,4)", "3.5", True),
            ("[1,3),[2,4)", "2.5", False),
            ("1", "1", False),
            ("[1,2)x", "1", False),
            ("[2,1)", "1.5", False),
        ):
            with self.subTest(spec=spec, version=version):
                self.assertEqual(contains(spec, version), held)


if __name__ == "__main__":
    _ = unittest.main()
