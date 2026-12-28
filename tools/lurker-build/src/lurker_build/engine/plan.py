"""Freeze an independent native Build before making any SSH connection."""

from dataclasses import asdict
from datetime import timedelta
import hashlib
import os
from pathlib import Path
import re
import secrets
import shutil
import tempfile
import tomllib

from lurker_build.common.dependencies import DIRECTORY, LEGACY_DIRECTORY
from lurker_build.common.layout import prepare_layout
from lurker_build.common.capacity import allocation_capacity
from lurker_build.common.commands import utc_now, utc_text
from lurker_build.common.inventory import HOST_IDS, default_site_path, ordered_hosts
from lurker_build.common.recipes.macos_inputs import ASSETS as MAC_ASSETS
from lurker_build.common.records import atomic_json, bounded_regular_file, json_bytes, load_json, read_json, sha256_file
from lurker_build.common.source import bundle_source, coordinator_git, package_tools, private_directory, worker_tools
from lurker_build.common.transport.jobs import MODULE
from lurker_build.common.version import tools_identity
from .netbsd_build import hammer2_path
from .verify import verify
from .validation import CONTROLS
from .stage import RELEASE_SECONDS
from .deb_build import ASSETS as LINUX_ASSETS


def reuse_packages(previous, work, output, version):
    """Carry verified packages and their original receipts into a separate retry."""
    old = read_plan(previous)
    if old["controls"] or old["version"] != version:
        raise ValueError("retry requires a release operation with the same package version")
    directory = Path(old["output"])
    audit = verify(previous, directory)
    required = sum(item["package"]["bytes"] + item.get("hammer2", {}).get("bytes", 0)
                   for item in read_json(previous / "results.json")["hosts"].values()
                   if item["status"] == "PASS")
    if not allocation_capacity({"reuse": (output, required)})["ready"]:
        raise ValueError(f"Insufficient storage at {output} for {required} bytes of verified packages")
    origins = {}
    for name, result in audit["hosts"].items():
        folder = previous / "hosts" / name
        terminal = folder / "terminal.json"
        if result.get("verification_error"):
            raise ValueError(f"{name}: {result['verification_error']}")
        if result["status"] != "PASS":
            progress = folder / "progress.json"
            if not terminal.exists() and progress.exists():
                state = read_json(progress)
                if state["intent"] and state.get("observation") != "stopped":
                    raise ValueError(f"{name}: collect the outstanding Build before retrying")
            if terminal.exists() and read_json(terminal)["status"] == "PASS":
                raise ValueError(f"{name}: collect the successful release before retrying")
            continue
        receipt = read_json(terminal)
        package = receipt["package"]
        origins[name] = old.get("reused", {}).get(name) or {
            "operation": old["operation"], "product": old["product"], "tools": old["tools"]}
        target = private_directory(work / "hosts" / name)
        for file in ("terminal.json", "collected.json"):
            shutil.copyfile(folder / file, target / file)
        private_directory(target / "logs")
        for stage in receipt["stages"]:
            for log in stage["logs"]:
                shutil.copyfile(folder / log["path"], target / log["path"])
        private_directory(output / name)
        shutil.copyfile(directory / package["path"], output / package["path"])
        if name == "netbsd" and "hammer2" in old:
            shutil.copyfile(directory / old["hammer2"], output / old["hammer2"])
    return origins


PROFILES = "tools/lurker-build/conf/profiles"
LOCKS = ("lurker/native/folder/cryfs/conan.lock", "lurker/native/folder/cryptomator/dependencies.lock.json",
         "lurker/native/folder/cryptomator/linux-patches/manifest.json")


def release_inputs(repo, commit, content, selected=HOST_IDS):
    """Freeze local targets alongside release inputs, preserving historical Git profiles."""
    def inventory(*paths):
        return coordinator_git(repo, "ls-tree", "-r", "--name-only", commit, "--", *paths).decode().splitlines()

    directory, profiles = DIRECTORY, PROFILES
    if not inventory("tools/lurker-build"):
        directory, profiles = LEGACY_DIRECTORY, "tools/lurker-env/src/lurker_env/environment/profiles"
        if not inventory(profiles):
            profiles = "tools/environment/src/profiles"
    names = inventory(directory, profiles, *LOCKS)
    records = {name: content(name) for name in names}
    digests = {name: hashlib.sha256(data).hexdigest() for name, data in records.items()}
    go = load_json(records[f"{directory}/folders.json"])["gocryptfs"]["go_minimum"]
    java = load_json(records[f"{directory}/setup.json"])["jdk"]["minimum"]
    targets = {}
    local = profiles == PROFILES and not any(name.startswith(profiles + "/") for name in names)
    for host in selected:
        path = f"{profiles}/{host}.json"
        if local:
            source = default_site_path().parent / "profiles" / f"{host}.json"
            if not source.is_file():
                raise ValueError(f"Missing Build profile {source}. See tools/lurker-build/README.md.")
            profile = read_json(source)
            if not isinstance(profile, dict) or profile.get("id") != host:
                raise ValueError(f"Expected Build profile for {host} in {source}")
        elif path in records:
            profile = load_json(records[path])
        else:
            continue
        targets[host] = {key: profile[key] for key in ("id", "release_pattern", "tool_search", "tools")
                         if key in profile}
        targets[host]["minimums"] = {"go": go, "java": java, **profile.get("package_minimums", {})}
    return digests, targets, directory


DEFAULT_OUTPUT = object()


def build_base(site):
    return site.roots["build_root"]


def prepare(site, repo, revision, output=DEFAULT_OUTPUT, *, version=None, previous=None, retry_of=None):
    selected = ordered_hosts(site.hosts)
    if previous is not None and set(read_plan(previous)["hosts"]) != set(selected):
        raise ValueError("Retry must keep the original Build targets")
    packages = site.roots["package_root"]
    if site.output_root.resolve().is_relative_to(Path(repo).resolve()):
        raise ValueError("output_root must be outside the product checkout")
    if output is not None and output is not DEFAULT_OUTPUT:
        output = Path(output).absolute()
        if output.resolve().parent != packages.resolve():
            raise ValueError("--output must be a directory directly under " + str(packages))
        if output.is_symlink() or (output.exists() and (not output.is_dir() or any(output.iterdir()))):
            raise ValueError("Build requires a fresh package directory")
        if site.output_root.resolve().is_relative_to(output.resolve()) or output.resolve().is_relative_to(
                build_base(site).resolve()):
            raise ValueError("package output would overlap Build records")
    version = worker_tools(version or tools_identity())
    prepare_layout(site.roots)
    root = private_directory(build_base(site))
    with tempfile.TemporaryDirectory(dir=root, prefix=".prepare-") as folder:
        work = Path(folder)
        product = bundle_source(repo, revision, work / "source.bundle")

        def content(name):
            return coordinator_git(repo, "show", product["commit"] + ":" + name)

        release = tomllib.loads(content("lurker/Cargo.toml").decode())["workspace"]["package"]["version"]
        if not isinstance(release, str) or not re.fullmatch(r"[0-9]+(?:\.[0-9]+){2}", release):
            raise ValueError("invalid native package version")
        dependencies, targets, directory = release_inputs(repo, product["commit"], content, selected)
        assets = {}
        if output is not None:
            names = sorted(set(MAC_ASSETS) | set(LINUX_ASSETS))
            present = coordinator_git(repo, "ls-tree", "-r", "--name-only", product["commit"], "--",
                                      *names).decode().splitlines()
            assets = {name: hashlib.sha256(content(name)).hexdigest() for name in names if name in present}
        tools = package_tools(work / "tools.zip", version)
        now = utc_now()
        identifier = now.strftime("build-%Y%m%dT%H%M%SZ-") + secrets.token_hex(16)
        if output is DEFAULT_OUTPUT:
            output = packages / identifier
        hosts = {name: asdict(site.hosts[name]) | {"devices": [], "allow_reboot": False,
                                                   "allow_physical_device_tests": False, "allow_hardware_stress_tests": False}
                 for name in selected}
        limit = timedelta(seconds=RELEASE_SECONDS) if output is not None else timedelta(hours=4)
        value = {"schema": 1, "operation": identifier, "created": utc_text(now),
                 "deadline": utc_text(now + limit), "product": product, "version": release,
                 "worker_module": MODULE, "tools": tools | {"commit": version["commit"]}, "hosts": hosts, "assets": assets,
                 "lockfile_sha256": hashlib.sha256(content("lurker/Cargo.lock")).hexdigest(),
                 "dependencies": dependencies, "targets": targets,
                 "controls": list(CONTROLS) if output is None else [],
                 "output": None if output is None else str(output.resolve())}
        if output is not None:
            private_directory(output)
            if output.is_symlink() or any(output.iterdir()):
                raise ValueError("package destination changed during preparation")
            # Reserve the output for this operation, including while the coordinator is offline.
            with (output / "manifest.json").open("xb") as stream:
                stream.write(json_bytes({"schema": 1, "packages": {}}))
                stream.flush()
                os.fsync(stream.fileno())
            if previous is not None:
                value["reused"] = reuse_packages(previous, work, output, release)
            if "netbsd" in value.get("reused", {}):
                # A retry preserves the original release, including pre-HAMMER2 builds.
                receipt = read_json(work / "hosts/netbsd/terminal.json")
                if "hammer2" in receipt:
                    value["hammer2"] = receipt["hammer2"]["path"]
            elif "netbsd" in hosts:
                value["hammer2"] = hammer2_path(load_json(content(f"{directory}/netbsd-hammer2.json"))["version"])
        if retry_of is not None:
            value["retry_of"] = retry_of
        atomic_json(work / "plan.json", value)
        atomic_json(work / "plan-sha256.json", {"sha256": sha256_file(work / "plan.json")})
        os.rename(work, root / identifier)
    return root / identifier


def read_metadata(root):
    """Read the frozen plan once. History polling must not hash the Git bundle."""
    root = Path(root)
    data = bounded_regular_file(root / "plan.json", 8 * 1024**2)
    digest = load_json(bounded_regular_file(root / "plan-sha256.json", 1024))
    if hashlib.sha256(data).hexdigest() != digest["sha256"]:
        raise ValueError("Build request changed after dispatch")
    plan = load_json(data)
    names = ordered_hosts(plan["hosts"])
    if plan.get("worker_module", MODULE) != MODULE:
        raise ValueError("Unknown Build worker")
    if (plan["operation"] != root.name or plan["schema"] != 1 or not isinstance(plan["hosts"], dict)
            or any(plan["hosts"][name]["id"] != name for name in names)
            or not set(plan.get("reused", {})).issubset(names)):
        raise ValueError("invalid Build request")
    return plan


def read_plan(root):
    root = Path(root)
    plan = read_metadata(root)
    for name, field in (("tools.zip", "tools"), ("source.bundle", "product")):
        path = root / name
        if (path.is_symlink() or not path.is_file() or path.stat().st_size != plan[field]["bytes"]
                or sha256_file(path) != plan[field]["sha256"]):
            raise ValueError("Build input changed: " + name)
    return plan
