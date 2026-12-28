#!/usr/bin/env python3
"""Run host setup from a source checkout."""

from pathlib import Path
import sys


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))
    from lurker_env.environment.cli import main

    raise SystemExit(main())
