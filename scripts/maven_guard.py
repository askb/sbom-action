# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Refuse a merge destination that is one of the merge's own inputs.

The action clears its destinations before merge mode runs, so one on a
reactor module's target/bom.json would delete that input first. Run as
the merge is, before the clearing:

  python -m scripts.maven_guard --top <dir> --pom <reactor-pom>
    --output <json-out>

The reactor names the modules, whatever their POM files are called. A
refusal, or a reactor discovery cannot read, prints one '::error::'
line and exits 1.
"""

from __future__ import annotations

import argparse
import os
import sys
from typing import cast

from scripts.maven_discovery import ReactorError, module_boms, relative, shown


def main(argv: list[str] | None = None) -> int:
    """Check the destination from the command line."""
    parser = argparse.ArgumentParser(
        description="Refuse a merge destination that is a module BOM."
    )
    _ = parser.add_argument("--top", required=True)
    _ = parser.add_argument("--pom", default="pom.xml")
    _ = parser.add_argument("--output", required=True)
    arguments = parser.parse_args(argv)
    top = cast("str", arguments.top)
    output = cast("str", arguments.output)
    try:
        if os.path.realpath(output) in module_boms(top, cast("str", arguments.pom)):
            raise ReactorError(
                f"Merge mode would overwrite the module BOM {relative(output, top)},"
                + " which it reads. Choose another filename_prefix or"
                + " output_directory."
            )
    except ReactorError as error:
        print(f"::error::{shown(str(error))}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
