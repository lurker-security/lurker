#!/usr/bin/env python3
"""Compatibility entry point for the installed native qualification worker."""

from lurker_lab.suites.worker_cli import main


if __name__ == "__main__":
    raise SystemExit(main())
