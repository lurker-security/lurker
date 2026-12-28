"""Check the macOS packaging libraries installed by Ansible."""

import json
import subprocess
from pathlib import Path

from lurker_env.common.runtime_inputs import DMG_PROBE, inputs, inventory

from .probes import capability


def inspect(python, cache, environment):
    site = Path(cache) / "macos-dmg-runtime/ansible/site-packages"
    versions = {name: wheel["version"] for name, wheel in inputs("macos-dmg")["packages"].items()}
    observed = {"site": str(site)}
    try:
        observed["files"] = inventory(site)
        result = subprocess.run([python, "-I", "-B", "-c", DMG_PROBE, str(site)],
                                env=environment, capture_output=True, text=True, timeout=30, check=True)
        observed["versions"] = json.loads(result.stdout)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        observed["problem"] = str(error)
    return capability("build.macos-dmg-runtime", versions, observed, observed.get("versions") == versions,
                      "Run the package playbook to install the macOS DMG libraries.")
