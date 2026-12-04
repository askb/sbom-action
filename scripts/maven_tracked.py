# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Ask git whether a repository tracks a module's BOM, for maven_discovery.

A BOM the repository owning its module tracks is not the build's output.
"""

from __future__ import annotations

import os
import subprocess

BOM = os.path.join("target", "bom.json")

# core.fsmonitor is forced off, since a repository's own configuration
# could otherwise name a program for git to run.
GIT = ("git", "-c", "core.fsmonitor=false")

# Variables that would point git at a repository other than the one
# owning the module.
GIT_ENVIRONMENT = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY",
)


def in_repository(directory: str) -> bool:
    """Whether a .git entry lies at or above ``directory``."""
    current = os.path.abspath(directory)
    while True:
        if os.path.lexists(os.path.join(current, ".git")):
            return True
        parent = os.path.dirname(current)
        if parent == current:
            return False
        current = parent


def git_tracked(module: str) -> bool | None:
    """Whether the repository owning ``module`` tracks its BOM.

    None means git could not answer: git is missing, or it refuses a
    repository it considers of dubious ownership. A module in no
    repository at all tracks nothing.
    """
    if not in_repository(module):
        return False
    environment = {
        key: value for key, value in os.environ.items() if key not in GIT_ENVIRONMENT
    }
    try:
        listed = subprocess.run(
            [*GIT, "-C", module, "ls-files", "-z", "--", BOM],
            capture_output=True,
            check=True,
            env=environment,
            timeout=60,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    return bool(listed)
