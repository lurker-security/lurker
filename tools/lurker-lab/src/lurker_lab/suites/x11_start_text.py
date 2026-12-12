"""Load the frozen X11 startup-text reference."""

from importlib.resources import files
import json

from .startup_text import compare_start_text


REFERENCE = '_assets/x11-start-text.json'


def observe_start_text(path, expected_sha256):
    reference = json.loads(files('lurker_lab').joinpath(REFERENCE).read_bytes())
    return compare_start_text(path, expected_sha256, REFERENCE, reference)
