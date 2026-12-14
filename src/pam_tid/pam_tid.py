#!/usr/bin/env python3
# Copyright (c) 2023-2026 Paul Durivage <pauldurivage+github@gmail.com>
"""Executable entry point for ``pam_tid``."""

from __future__ import annotations

import sys

from pam_tid.cli import main as cli_main


def main() -> int:
    """Invoke the ``pam_tid`` command-line interface.

    Returns:
        POSIX exit status code.
    """
    return cli_main()


if __name__ == "__main__":
    sys.exit(main())
