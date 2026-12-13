"""Freeze the selected round and all expected inputs before host observation."""

from dataclasses import asdict
from datetime import timedelta
from functools import partial
import hashlib
from importlib.resources import files
from pathlib import Path
import re
import secrets
import subprocess
import tempfile
import uuid

from lurker_lab.common.assets import source_path
from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.common.records import json_bytes
from lurker_lab.common.source import bundle_source, package_tools, private_directory
from lurker_lab.common.version import tools_identity
from lurker_lab.environment.profiles import load_profile
from .baseline import freeze_baseline
from .candidate_catalog import candidate_catalog
from .candidates import candidate_bytes, candidate_input_path, load_candidates
from .catalog import qualification_catalog
from .commands import utc_now, utc_text
from .deb_build import ASSETS
from .development_catalog import development_catalog
from .execution_order import execution_order
from .macos_inputs import ASSETS as MACOS_ASSETS
from .fixtures import add_reader_bundle, pilot_fixtures, qualification_fixtures
from .frozen import freeze_archive
from .handoff import planned_handoff
from .operations import supported_operations
from .payload_spec import storage_sources
from .qualification_scope import filesystem_scope
from .worker_dependencies import include_renderer


PLATFORMS = {"archlinux": "Arch Linux", "debian": "Debian", "ubuntu": "Ubuntu", "fedora": "Fedora",
             "opensuse": "openSUSE", "gentoo": "Gentoo", "freebsd": "FreeBSD", "netbsd": "NetBSD",
             "openbsd": "OpenBSD", "dragonflybsd": "DragonFly BSD", "macos": "macOS"}


def source_bytes(repo, commit, name):
    return subprocess.check_output(["git", "--no-optional-locks", "-C", str(repo), "show", commit + ":" + name])


def prepare_pilot(site, repo, revision, host_id, *, version=None, identifier=None, suite="smoke",
                  candidate_manifest=None, case_keys=()):
    if host_id == "all":
        if set(site.hosts) != set(HOST_IDS):
            raise ValueError("all-host development requires all eleven configured host IDs")
        hosts = sorted(site.hosts)
    elif host_id in site.hosts:
        hosts = [host_id]
    else:
        raise ValueError("pilot requires a configured host ID or all")
    if candidate_manifest is None:
        registered = {host: supported_operations(host) for host in hosts}
        select = partial(development_catalog, hosts, registered=registered, suite=suite)
        return prepare_round(site, repo, revision, hosts, select, version=version, identifier=identifier, suite=suite)
    suites = (suite,) if isinstance(suite, str) else tuple(suite)
    registered = {host: supported_operations(host) for host in HOST_IDS}
    reboot_hosts = {host.id for host in site.hosts.values() if host.reboot_guest}
    select = partial(candidate_catalog, hosts, registered=registered, suites=suites, cases=case_keys,
                     reboot_hosts=reboot_hosts)
    manifests = ([Path(candidate_manifest)] if isinstance(candidate_manifest, (str, Path))
                 else [Path(path) for path in candidate_manifest])
    candidate = (manifests, suites, case_keys)
    return prepare_round(site, repo, revision, hosts, select, version=version, identifier=identifier, suite="candidate",
                         candidate=candidate)


def prepare_qualification(site, repo, revision, *, version=None, identifier=None):
    if set(site.hosts) != set(HOST_IDS):
        raise ValueError("full qualification requires all eleven configured host IDs")
    usb = any(device["kind"] == "physical-sample" for device in site.hosts["macos"].devices)
    reboot_hosts = {host.id for host in site.hosts.values() if host.reboot_guest}
    return prepare_round(site, repo, revision, sorted(HOST_IDS),
                         partial(qualification_catalog, mac_usb_assigned=usb, reboot_hosts=reboot_hosts),
                         version=version, identifier=identifier, mac_usb_assigned=usb)


def prepare_round(site, repo, revision, hosts, select, *, version=None, identifier=None, suite=None,
                  mac_usb_assigned=False, candidate=None):
    qualification = suite is None
    # Adapter coverage is checked before source transfers, downloads or SSH.
    select("0" * 64)
    version = version or tools_identity()
    profiles = {host: load_profile(host) for host in hosts}
    handoffs = {host: planned_handoff(site.output_root, host, profiles[host]["sha256"]) for host in hosts}
    root = private_directory(site.output_root)
    with tempfile.TemporaryDirectory(prefix=".round-inputs-", dir=root) as temporary:
        temporary = Path(temporary)
        source = bundle_source(repo, revision, temporary / "source.bundle")
        lockfile = hashlib.sha256(source_bytes(repo, source["commit"], "Cargo.lock")).hexdigest()
        catalog, rows = select(lockfile)
        for host in hosts:
            execution_order([row for row in rows if row["host"] == host], catalog["recipes"])
        selected_assets = sorted({name for host in hosts for name in (MACOS_ASSETS if host == "macos" else ASSETS)})
        assets = {name: hashlib.sha256(source_bytes(repo, source["commit"], name)).hexdigest() for name in selected_assets}
        storage_inputs = storage_sources()
        needs_storage_inputs = any(recipe["parameters"].get("inputs") == storage_inputs
                                   for recipe in catalog["recipes"].values())
        fixture_loader = qualification_fixtures if qualification or needs_storage_inputs else pilot_fixtures
        needs_public_payload = any("input" in recipe["parameters"] for recipe in catalog["recipes"].values())
        if suite == "dragonfly-abi" or (candidate is not None and not needs_storage_inputs and not needs_public_payload):
            fixtures, payloads = {"schema": 1, "kind": "pilot", "payloads": {}}, {}
        else:
            fixtures, payloads = fixture_loader(site.fixture_cache)
        if any("reader_seed" in recipe["parameters"] for recipe in catalog["recipes"].values()):
            add_reader_bundle(fixtures, payloads, site.fixture_cache)
        inventory = {"schema": 1, "site_sha256": site.sha256,
                     "hosts": {name: asdict(host) for name, host in sorted(site.hosts.items())}}
        inventory_data, fixture_data = json_bytes(inventory), json_bytes(fixtures)
        package_tools(temporary / "tools.zip", version)
        renderer = include_renderer(temporary / "tools.zip")
        now = utc_now()
        prefix = "round-" if qualification else "pilot-"
        if identifier is None:
            suffix = secrets.token_hex(16) if qualification else uuid.uuid4().hex[:8]
            identifier = prefix + now.strftime("%Y%m%dT%H%M%SZ") + "-" + suffix
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,127}", identifier):
            raise ValueError("invalid round identity")
        plan = {"schema": 1, "round": identifier, "created": utc_text(now), "deadline": utc_text(now + timedelta(days=7)),
                "product_commit": source["commit"], "product_tree": source["tree"], "suite_commit": version["commit"],
                "inventory_sha256": hashlib.sha256(inventory_data).hexdigest(), "fixtures_sha256": hashlib.sha256(fixture_data).hexdigest(),
                "hosts": hosts, "plan": rows}
        selection = {"smoke": "build, installed CLI and age passphrase cases",
                     "dragonfly-abi": "DragonFly Y03 pinned Go and FUSE ABI controls",
                     "dragonfly-platform": "one build, both DragonFly Y01 file lifecycles, the Y02 HAMMER2 file, five Y04 gocryptfs backings, Y05 replacement controls, nine Y06 helper and process-loss cases, Y08 FAT32 exchange, and three R03 CLI recovery cases",
                     "dragonfly-device": "one build, V01 LUKS1 and VeraCrypt on DragonFly files and assigned partitions, Y02 VeraCrypt on the file and assigned partition, and V02 file and assigned partition backings",
                     "dragonfly-reboot": "one build, five independent DragonFly V10 routes and one Y07 reboot with all three directory engines on the assigned HAMMER2 partition",
                     "dragonfly-luks1-metadata": "build, DragonFly LUKS1 V09 create profiles and UFS1 authentication",
                     "dragonfly-disk-metadata": "one build, DragonFly LUKS1 and VeraCrypt V09, S01 and age passphrase cases",
                     "file": "build, installed CLI and E01 through E11 file cases",
                     "frontend": "build, S01, S02, S08, S05, S06 and S07, and age passphrase cases",
                     "storage": "build, installed native S03/S04, S01 and age passphrase cases",
                     "linux-btrfs": "build, LUKS2 and kernel VeraCrypt Btrfs file and owned-device V01, V04–V06, LUKS2 V08, S01 and age passphrase cases",
                     "linux-userspace-veracrypt": "build, login-user VeraCrypt V01 on Btrfs, ext4, XFS, exFAT, NTFS and FAT32, Btrfs V04–V06, S01 and age passphrase cases",
                     "linux-luks1": "build, installed LUKS1 Btrfs, ext4 and XFS V01 and Btrfs V04–V06, S01 and age passphrase cases",
                     "linux-ext4": "build, installed LUKS2 and kernel VeraCrypt ext4 V01 on files and owned devices, S01 and age passphrase cases",
                     "linux-xfs": "build, installed LUKS2 and kernel VeraCrypt XFS V01 on files and owned devices, S01 and age passphrase cases",
                     "linux-ntfs": "build, Linux L04 access, NTFS V01 in LUKS1, LUKS2 and kernel VeraCrypt files and owned devices, V02 on NTFS backing, S01 and age passphrase cases",
                     "linux-exfat": "build, installed exFAT V01 in LUKS1, LUKS2 and kernel VeraCrypt files and owned devices, V02 on exFAT backing, S01 and age passphrase cases",
                     "linux-hammer2": "build, installed HAMMER2 file and owned-device V01 and directory-backed V02, S01 and age passphrase cases",
                     "linux-zfs": "build, installed OpenZFS file and owned-device V01 and directory-backed V02, S01 and age passphrase cases",
                     "linux-apfs": "build, installed APFS file and owned-device V01 and directory-backed V02, S01 and age passphrase cases",
                     "linux-create-refusal": "build, Linux V07 disk-file and directory create refusals, S01 and age passphrase cases",
                     "freebsd-profile": "build, installed FreeBSD F01–F05 including assigned F02 partitions, R02, V03, GELI V09, S01 and age passphrase cases",
                     "freebsd-device-storage": "one build, all FreeBSD V01 GELI and VeraCrypt files and assigned partitions, S01 and age passphrase cases",
                     "openbsd": "build, installed OpenBSD O04 CryFS authorization, V03 and O05 reader imports, S01 and age passphrase cases",
                     "openbsd-device-storage": "build and installed OpenBSD V01 CRYPTO and RAID1C whole disks and VeraCrypt data partitions",
                     "netbsd": "build, NetBSD N02 and V01 on the assigned CGD wedge, N03 NTFS access, N04 CryFS on NTFS, N05 CryFS mapping, V09 CGD metadata, S01 and age passphrase cases",
                     "netbsd-wedge": "build, NetBSD N02 and V01 on the assigned CGD wedge, V01 file cases, S01 and age passphrase cases",
                     "macos-images": "build, macOS M01 Apple and APFS file cases, Apple, native APFS and VeraCrypt V09 profiles, S01 and age passphrase cases",
                     "macos-storage": "build, V01 Apple, APFS and VeraCrypt files, V01 APFS and VeraCrypt virtual GPT partitions, and V02 directory engines on plain APFS, ext4, exFAT, UFS2, NTFS and ZFS",
                     "macos-reopen": "build, macOS M05 on six backends with M01, M03 and M04 prerequisites, S01 and age passphrase cases",
                     "macos-platform": "build, macOS M02 through M04 file-backed cases, M06 policy blocks, S01 and age passphrase cases",
                     "macos-directory": "build, macOS M03 gocryptfs and CryFS directory cases, S01 and age passphrase cases",
                     "macos-preferences": "build, Mac R01 SQLite, R02 preferences, R07 password entry, R08 VeraCrypt keyfiles, S01 and age passphrase cases",
                     "linux-preferences": "build, Linux R02 preferences on three installed directory engines, S01 and age passphrase cases",
                     "linux-directory": "build, Linux V02 lifecycle on Btrfs, ext4, XFS, exFAT, NTFS, HAMMER2, OpenZFS, APFS, UFS1 and UFS2, V04–V06 directory refusals, V09 metadata for all three directory engines, S01 and age passphrase cases",
                     "policy": "build, Linux L08 file and device refusals, S01 and age passphrase cases",
                     "regression": "build, Linux and BSD R01, R02, R04, R05, R07 and R08 routes, Linux, FreeBSD, NetBSD and DragonFly R03, R06 on all hosts, S01 and age passphrase cases",
                     "linux-keyslots": "build, Linux L01 LUKS1 and LUKS2 header and mounted payload checks, S01 and age passphrase cases",
                     "linux-luks-metadata": "build, Linux V09 LUKS1 and LUKS2 profiles, S01 and age passphrase cases",
                     "linux-veracrypt-metadata": "build, Linux V09 VeraCrypt kernel-backed and login-user profiles, S01 and age passphrase cases",
                     "bsd-veracrypt-metadata": "build, FreeBSD, OpenBSD and DragonFly VeraCrypt V09 with AES, Serpent and Twofish, passphrase and keyfile, S01 and age passphrase cases",
                     "openbsd-softraid-metadata": "build, OpenBSD CRYPTO and RAID1C V09 with native metadata and FFSv2 authentication",
                     "directory-metadata": "build, V09 gocryptfs and Cryptomator profiles on Linux, FreeBSD, DragonFly and macOS, CryFS on all hosts, PEFS on FreeBSD, S01 and age passphrase cases",
                     "storage-options": "build, V08 installed storage option refusals, BSD V04–V07 file and directory refusals, S01 and age passphrase cases",
                     "bsd-file-refusals": "build, BSD V04 wrong passphrase, V05 duplicate opens, V06 busy close and V07 protected file destination refusals, S01 and age passphrase cases",
                     "linux-cross-mode": "build, Linux L02 VeraCrypt cross-mode case, S01 and age passphrase cases",
                     "linux-force": "build, Linux L03 closed and attached file replacement, S01 and age passphrase cases",
                     "bsd-file-storage": "build, BSD V01 default and VeraCrypt file vault lifecycles, S01 and age passphrase cases",
                     "bsd-directory-storage": "build, BSD V02 directory vault lifecycle including FreeBSD UFS1, UFS2, exFAT and NTFS, S01 and age passphrase cases",
                     "linux-ufs2-namespace": "build, Linux L05 UFS2 file and directory namespace and V01 LUKS1, LUKS2 and VeraCrypt UFS2 file cases, S01 and age passphrase cases",
                     "linux-tagged-mount": "build, Linux L06 tagged LUKS2 source close, S01 and age passphrase cases",
                     "linux-wayland": "build, installed Linux L07 private Wayland input and normal close, S01 and age passphrase cases",
                     "distribution": "build, selected native Linux distribution storage cases, S01 and age passphrase cases",
                     "implemented": "B01 through B06, S01, S02, Linux, FreeBSD and NetBSD S03/S04, S08, S05, S06 and S07, E01 through E11 and Linux L08 file and device refusals"}.get(suite)
        if suite == "candidate":
            matrix = {host: ["not selected"] * 10 for host in hosts}
            limits = ["Product tests use an existing candidate. Build and package-cycle cases are outside this plan."]
        elif qualification:
            matrix = {host: filesystem_scope(host, mac_usb_assigned=mac_usb_assigned and host == "macos")
                      for host in hosts}
            limits = ["FAT32 exchange cases are listed separately in the case results.",
                      "Mac USB sample assignment is " + ("present." if mac_usb_assigned else "absent.")]
        else:
            matrix = {host: ["not selected"] * 10 for host in hosts}
            limits = ["Development pilot: " + selection + " only.",
                      "Complete filesystem, device, desktop and recovery qualification remains outside this pilot scope."]
        presentation = {"schema": 1, "kind": "qualification" if qualification else "pilot",
                        "platforms": {host: PLATFORMS[host] for host in hosts}, "matrix": matrix, "limits": limits}
        presentation["limits"].extend(host + ": setup is unavailable (" + handoffs[host]["problem"] + ")."
                                      for host in hosts if handoffs[host]["status"] != "available")
        if suite in {"frontend", "implemented"}:
            presentation["limits"].append("The Mac S05 window check requires its login session and Accessibility approval. The shared Mac policy blocks S07.")
            presentation["limits"].append("S06 uses the installed desktop for create, three unlock/use/lock cycles, mounted payloads, helper execution checks, and native release. Mac S06 requires Accessibility, posted input, Screen Recording and native helper observation.")
            presentation["limits"].append("Linux and BSD S07 use the installed create form, normal cancellation, and native helper execution observation with two controls.")
            presentation["limits"].append("X11 S05 verifies two readable startup lines. Mac S05 covers window lifecycle and leaves font readability unverified.")
        if not qualification and any(row["id"] == "S03" for row in rows):
            presentation["limits"].append("S03 and S04 exercise the installed CLI and helper on Linux, FreeBSD and NetBSD.")
        if any(row["id"] == "N01" for row in rows):
            presentation["limits"].append("NetBSD N01 checks that CGD requires the original sidecar and verifies the reopened files after restoration.")
        if not qualification and any(row["id"] == "L08" for row in rows):
            presentation["limits"].append("L08 covers APFS, UFS2, HAMMER2 and ZFS file refusals and one owned-loop device refusal. This gives no physical-device qualification credit.")
        if suite == "linux-keyslots":
            presentation["limits"].append("L01 checks regular-file keyslots and volume-key authentication. Mounted plaintext checks remain open.")
        inputs = {"catalog.json": json_bytes(catalog), "fixtures.json": fixture_data, "inventory.json": inventory_data,
                  "profiles.json": json_bytes({"schema": 1, "hosts": profiles}),
                  "presentation.json": json_bytes(presentation), "report.html.j2": files("lurker_lab").joinpath("_assets/report.html.j2").read_bytes()
                      if files("lurker_lab").joinpath("_assets/report.html.j2").is_file()
                      else source_path(Path(__file__).resolve().parents[1], "_assets/report.html.j2").read_bytes(),
                  "source.bundle": (temporary / "source.bundle").read_bytes(), "source.json": json_bytes(source),
                  "renderer.json": json_bytes(renderer),
                  "tools.zip": (temporary / "tools.zip").read_bytes(), "tools.json": json_bytes(version),
                  **{"setup/" + host + ".json": json_bytes(handoffs[host]) for host in hosts},
                  "source-assets.json": json_bytes({"schema": 1, "commit": source["commit"], "files": assets}), **payloads}
        destination = root / ("rounds" if qualification else "pilots") / identifier
        if candidate is not None:
            manifests, suites, case_keys = candidate
            origin = {}
            for path in manifests:
                for host, entry in load_candidates(path, skip_unavailable=True)["packages"].items():
                    if host in origin:
                        raise ValueError("more than one candidate manifest supplies target " + host)
                    origin[host] = (path, entry)
            selected = {}
            for host in hosts:
                if host not in origin:
                    selected[host] = {"problem": "candidate package is unavailable for this target"}
                    continue
                path, entry = origin[host]
                if "problem" in entry:
                    selected[host] = entry
                    continue
                package = entry["package"]
                if (package["product_commit"], package["product_tree"]) != (source["commit"], source["tree"]):
                    selected[host] = {"problem": "candidate package differs from the requested product"}
                    continue
                try:
                    data = candidate_bytes(path.parent, host, entry)
                except (OSError, ValueError) as error:
                    selected[host] = {"problem": str(error)}
                    continue
                selected[host] = entry
                inputs[candidate_input_path(host, package)] = data
            inputs["candidate-inputs.json"] = json_bytes({"schema": 1, "suites": list(suites), "cases": list(case_keys),
                                                          "lockfile_sha256": lockfile, "hosts": selected})
            plan.update(schema=2, candidate_sha256=hashlib.sha256(inputs["candidate-inputs.json"]).hexdigest())
        if site.baseline_snapshot is not None:
            baseline_bytes = json_bytes(freeze_baseline(site.baseline_snapshot))
            plan["baseline_sha256"] = hashlib.sha256(baseline_bytes).hexdigest()
            inputs["baseline.json"] = baseline_bytes
        freeze_archive(destination, plan, inputs)
    return destination
