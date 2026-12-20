"""Read the reference artwork hashes frozen in the QA wheel, never the candidate."""

import hashlib
import json

from lurker_lab.common.assets import asset_bytes
from lurker_lab.common.recipes.desktop_assets import DESKTOP_ASSETS, ENTRY, EXPORTS, MANIFEST, MASTER


def icon_digests():
    data = asset_bytes("_assets/icon-manifest.json")
    manifest = json.loads(data)
    if (manifest["schema"] != 1 or manifest["source"] != MASTER
            or set(manifest["icons"]) != set(EXPORTS.values())):
        raise ValueError("invalid reference icon manifest")
    return {MASTER: manifest["source_sha256"], MANIFEST: hashlib.sha256(data).hexdigest(),
            **manifest["icons"]}


def desktop_digests(prefix):
    hashes = icon_digests()
    hashes[ENTRY] = hashlib.sha256(asset_bytes("_assets/lurker.desktop")).hexdigest()
    assets = {prefix + path: hashes[name] for name, path in DESKTOP_ASSETS.items()}
    if prefix == "usr/":
        assets["usr/lib/tmpfiles.d/lurker.conf"] = hashlib.sha256(asset_bytes("_assets/lurker.conf")).hexdigest()
    return assets


def verify_desktop(inventory):
    """A package's own stage manifest cannot attest to the approved artwork."""
    expected = desktop_digests("")
    for name, sha in expected.items():
        if inventory.get(name) != {"sha256": sha, "executable": False}:
            raise ValueError("desktop asset differs from approved artwork: " + name)
    return expected.keys()
