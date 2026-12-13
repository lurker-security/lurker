#!/usr/bin/env python3
"""Compatibility entry point for the separately installed qualification tool."""

from lurker_lab.suites.cli import main


if __name__ == "__main__":
    raise SystemExit(main())
