#!/usr/bin/env python3
"""Unified entry point for running search_vulns database updates.

This helper wraps the CLI in a repeatable way so local developers and CI/CD
pipelines (for example GitHub Actions) can trigger the "update" or
"full-update" flows without providing custom config files. MITRE ingestion is
included automatically via the default configuration.
"""

from __future__ import annotations

import argparse
import os
import shlex
import subprocess
import sys
from pathlib import Path
from typing import List


def _project_root() -> Path:
    """Return the repository root directory."""

    return Path(__file__).resolve().parent.parent


def _build_command(mode: str, include_artifacts: bool, extra_args: List[str]) -> List[str]:
    """Translate the high level invocation into a concrete subprocess command."""

    cli_entry = _project_root() / "search_vulns.py"

    command: List[str] = [sys.executable, str(cli_entry)]
    if mode == "full":
        command.append("--full-update")
        if include_artifacts:
            command.append("-a")
    else:
        command.append("-u")

    if extra_args:
        command.extend(extra_args)

    return command


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Run search_vulns updates with sensible defaults. The MITRE module is\n"
            "included automatically; no extra configuration is required."
        )
    )
    parser.add_argument(
        "--mode",
        choices=["update", "full"],
        default="update",
        help=(
            "Choose between the incremental 'update' (default) or the full rebuild\n"
            "'full'."
        ),
    )
    parser.add_argument(
        "--include-artifacts",
        action="store_true",
        help=(
            "When running in full mode, pass -a/--artifacts to search_vulns.py so the\n"
            "generated artifact list is printed as JSON. Ignored for incremental updates."
        ),
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print the command that would be executed and exit without running it.",
    )
    parser.add_argument(
        "extra_args",
        nargs=argparse.REMAINDER,
        help=(
            "Optional extra arguments forwarded verbatim to search_vulns.py. Use the --\n"
            "separator when invoking this script (e.g. -- --config my_config.json)."
        ),
    )

    args = parser.parse_args()

    project_root = _project_root()
    command = _build_command(args.mode, args.include_artifacts, args.extra_args or [])

    print("[runner] Using project root:", project_root)
    print("[runner] Executing:", shlex.join(command))

    if args.dry_run:
        print("[runner] Dry-run requested; nothing executed.")
        return 0

    env = os.environ.copy()
    # Ensure module selection is not restricted in CI unless explicitly desired.
    env.pop("SEARCH_VULNS_MODULE_WHITELIST", None)

    try:
        subprocess.run(command, check=True, env=env, cwd=project_root)
    except subprocess.CalledProcessError as exc:
        print("[runner] Update command failed with exit code", exc.returncode)
        return exc.returncode

    return 0


if __name__ == "__main__":
    sys.exit(main())
