"""Make Build and Environment importable only in the archived source controls."""

from pathlib import Path
import sys


for tool in ("lurker-build", "lurker-env"):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / tool / "src"))
