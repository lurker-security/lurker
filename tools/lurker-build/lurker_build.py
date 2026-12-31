#!/usr/bin/env python3
"""Run native builds from a source checkout."""

import os
import sys
from pathlib import Path

if __name__ == "__main__":
    project = Path(__file__).resolve().parent
    venv = project / ".venv"
    python = venv / "bin/python"
    if python.is_file():
        # Compare directories because different venvs can symlink to the same Python.
        if Path(sys.executable).parent != python.parent:
            os.execv(python, [str(python), *sys.orig_argv[1:]])
        os.environ["VIRTUAL_ENV"] = str(venv)
        if os.get_exec_path()[0] != str(python.parent):
            os.environ["PATH"] = os.pathsep.join([str(python.parent), *os.get_exec_path()])

    sys.path.insert(0, str(project / "src"))
    from lurker_build.engine.cli import main

    raise SystemExit(main())
