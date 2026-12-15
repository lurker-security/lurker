#!/usr/bin/env python3
"""Entry point for the installed OpenBSD CryFS authorization check."""

from lurker_lab.suites.openbsd.openbsd_cryfs_authorization import main


if __name__ == "__main__":
    raise SystemExit(main())
