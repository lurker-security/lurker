#!/usr/bin/env python3
"""Run lurker-env directly from a source checkout."""

from pathlib import Path
import sys


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "common/src"))
    from lurker_lab.environment.cli import main

    raise SystemExit(main())
