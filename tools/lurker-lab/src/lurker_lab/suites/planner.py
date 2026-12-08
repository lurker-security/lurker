"""Freeze a development pilot and all expected inputs before host observation."""

from dataclasses import asdict
from datetime import timedelta
import hashlib
from importlib.resources import files
from pathlib import Path
import re
import subprocess
import tempfile
import uuid

from lurker_lab.common.assets import source_path
from lurker_lab.common.records import json_bytes
from lurker_lab.common.source import bundle_source, package_tools, private_directory
from lurker_lab.common.version import tools_identity
from lurker_lab.environment.profiles import load_profile
from .development_catalog import development_catalog
from .commands import utc_now, utc_text
from .deb_build import ASSETS
from .macos_inputs import ASSETS as MACOS_ASSETS
from .fixtures import pilot_fixtures
from .frozen import freeze_archive
from .handoff import local_handoff
from .operations import supported_operations


PLATFORMS = {"archlinux": "Arch Linux", "debian": "Debian", "ubuntu": "Ubuntu", "fedora": "Fedora",
             "opensuse": "openSUSE", "gentoo": "Gentoo", "freebsd": "FreeBSD", "netbsd": "NetBSD",
             "openbsd": "OpenBSD", "dragonflybsd": "DragonFly BSD", "macos": "macOS"}


def source_bytes(repo, commit, name):
    return subprocess.check_output(["git", "--no-optional-locks", "-C", str(repo), "show", commit + ":" + name])


def prepare_pilot(site, repo, revision, host_id, *, version=None, identifier=None, suite="smoke"):
    if host_id not in site.hosts:
        raise ValueError("pilot requires one configured host ID")
    registered = supported_operations(host_id)
    # Adapter coverage is checked before source transfers, downloads or SSH.
    development_catalog([host_id], "0" * 64, registered, suite=suite)
    version = version or tools_identity()
    profile = load_profile(host_id)
    handoff = local_handoff(site.output_root, host_id, profile["sha256"])
    root = private_directory(site.output_root)
    with tempfile.TemporaryDirectory(prefix=".pilot-inputs-", dir=root) as temporary:
        temporary = Path(temporary)
        source = bundle_source(repo, revision, temporary / "source.bundle")
        lockfile = source_bytes(repo, source["commit"], "Cargo.lock")
        catalog, rows = development_catalog([host_id], hashlib.sha256(lockfile).hexdigest(), registered, suite=suite)
        selected_assets = MACOS_ASSETS if host_id == "macos" else ASSETS
        assets = {name: hashlib.sha256(source_bytes(repo, source["commit"], name)).hexdigest() for name in selected_assets}
        fixtures, payloads = pilot_fixtures(site.fixture_cache)
        inventory = {"schema": 1, "site_sha256": site.sha256,
                     "hosts": {name: asdict(host) for name, host in sorted(site.hosts.items())}}
        inventory_data, fixture_data = json_bytes(inventory), json_bytes(fixtures)
        package_tools(temporary / "tools.zip", version)
        now = utc_now()
        identifier = identifier or "pilot-" + now.strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,127}", identifier):
            raise ValueError("invalid pilot round identity")
        plan = {"schema": 1, "round": identifier, "created": utc_text(now), "deadline": utc_text(now + timedelta(days=7)),
                "product_commit": source["commit"], "product_tree": source["tree"], "suite_commit": version["commit"],
                "inventory_sha256": hashlib.sha256(inventory_data).hexdigest(), "fixtures_sha256": hashlib.sha256(fixture_data).hexdigest(),
                "hosts": [host_id], "plan": rows}
        selection = {"smoke": "build, installed CLI and age passphrase cases",
                     "file": "build, installed CLI and E01 through E11 file cases",
                     "frontend": "build, S01, S02, S08 and age passphrase cases",
                     "implemented": "B01 through B06, S01, S02, S08 and E01 through E11"}[suite]
        presentation = {"schema": 1, "kind": "pilot", "platforms": {host_id: PLATFORMS[host_id]},
                        "matrix": {host_id: ["not selected"] * 10},
                        "limits": ["Development pilot: " + selection + " only.",
                                   "Filesystem, device, desktop and recovery qualification remains outside this pilot scope."]}
        inputs = {"catalog.json": json_bytes(catalog), "fixtures.json": fixture_data, "inventory.json": inventory_data,
                  "profiles.json": json_bytes({"schema": 1, "hosts": {host_id: profile}}),
                  "presentation.json": json_bytes(presentation), "report.html.j2": files("lurker_lab").joinpath("_assets/report.html.j2").read_bytes()
                      if files("lurker_lab").joinpath("_assets/report.html.j2").is_file()
                      else source_path(Path(__file__).resolve().parents[1], "_assets/report.html.j2").read_bytes(),
                  "source.bundle": (temporary / "source.bundle").read_bytes(), "source.json": json_bytes(source),
                  "tools.zip": (temporary / "tools.zip").read_bytes(), "tools.json": json_bytes(version),
                  "setup/" + host_id + ".json": json_bytes(handoff),
                  "source-assets.json": json_bytes({"schema": 1, "commit": source["commit"], "files": assets}), **payloads}
        destination = root / "pilots" / identifier
        freeze_archive(destination, plan, inputs)
    return destination
