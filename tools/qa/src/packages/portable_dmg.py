"""Inspect one supplied Mac disk image under the worker's machine lock."""

from contextlib import contextmanager
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys

from lurker_lab.common.transport.jobs import process_identity
from lurker_lab.common.records import atomic_json, sha256_file
from lurker_lab.common.transport.ssh import Identity
from lurker_lab.common.formats.macos_app import tree_files
from lurker_lab.common.formats.macos_images import attachment, image_inventory, readonly_volume
from .portable_dmg_profile import ASSETS, audit_app
from lurker_lab.suites.schema import digest


HDIUTIL = "/usr/bin/hdiutil"
CODESIGN = "/usr/bin/codesign"
VERIFY = [CODESIGN, "--verify", "--deep", "--strict"]


class RetainedAttachment(ValueError):
    """Retain the machine lock and scratch directory until reconciliation."""

    retained = True


def command(journal, label, argv):
    root = journal / label
    root.mkdir(mode=0o700)
    environment = {"HOME": str(Path.home()), "PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C", "TZ": "UTC"}
    atomic_json(root / "intent.json", {"schema": 1, "argv": argv, "cwd": str(journal), "environment": environment})
    stdout, stderr = root / "native.log", root / "stderr.log"
    with stdout.open("xb") as out, stderr.open("xb") as err:
        child = subprocess.Popen(argv, cwd=journal, env=environment, stdin=subprocess.DEVNULL, stdout=out, stderr=err)
        try:
            atomic_json(root / "process.json", {"pid": child.pid, "signature": process_identity(child.pid)})
        finally:
            try:
                status = child.wait(timeout=600)
            except subprocess.TimeoutExpired as error:
                raise RetainedAttachment(f"{label} timed out with pending child {child.pid} in {journal}") from error
    atomic_json(root / "result.json", {"schema": 1, "exit": status, "log_sha256": sha256_file(stdout),
                                        "log_bytes": stdout.stat().st_size, "stderr_sha256": sha256_file(stderr),
                                        "stderr_bytes": stderr.stat().st_size})
    if status:
        raise ValueError(f"{label} exited {status}, see {stderr}")
    if stdout.stat().st_size > 16 * 1024**2 or stderr.stat().st_size > 65536:
        raise ValueError(f"{label} exceeded native metadata limits")
    return stdout.read_bytes()


@contextmanager
def mounted(path, scratch, sha256):
    mount = scratch / "mounted"
    mount.mkdir(mode=0o700)

    def inventory(label):
        return image_inventory(command(scratch, label, [HDIUTIL, "info", "-plist"]))

    def observe(label, volume_label):
        images = inventory(label)
        owned = [item for item in images if item["image"] == str(path)]
        if (owned != [{"image": str(path), "devices": attached["devices"]}]
                or [item for item in images if item["image"] != str(path)] != baseline):
            raise ValueError("DMG attachment or device inventory changed")
        volume = command(scratch, volume_label, ["/usr/sbin/diskutil", "info", "-plist", str(mount)])
        return readonly_volume(volume, attached)

    baseline = inventory("images-before")
    if any(item["image"] == str(path) for item in baseline):
        raise ValueError("DMG is already attached outside this operation")
    command(scratch, "verify-image", [HDIUTIL, "verify", str(path)])
    atomic_json(scratch / "attachment-intent.json", {"schema": 1, "candidate": str(path), "sha256": sha256,
                                                     "mount": str(mount), "baseline": baseline})
    try:
        attached = attachment(command(scratch, "attach", [
            HDIUTIL, "attach", "-readonly", "-nobrowse", "-noautoopen", "-mountpoint", str(mount),
            "-plist", str(path)]), str(mount))
        atomic_json(scratch / "attachment.json", attached)
        volume = observe("images-attached", "volume-info")
    except Exception as error:
        raise RetainedAttachment(f"unverified DMG attachment in {scratch}: {error}") from error
    try:
        yield mount, volume
    finally:
        original = sys.exception()
        if isinstance(original, RetainedAttachment):
            # The signature verifier may still be reading the mounted image.
            raise original
        try:
            if observe("images-before-detach", "volume-before-detach") != volume:
                raise ValueError("DMG volume identity changed before detach")
            atomic_json(scratch / "detach-intent.json", attached)
            command(scratch, "detach", [HDIUTIL, "detach", attached["whole"]])
            if inventory("images-after") != baseline:
                raise ValueError("original image inventory was not restored")
            atomic_json(scratch / "detached.json", volume)
        except Exception as error:
            problem = f"{original}, " if original else ""
            raise RetainedAttachment(f"{problem}unverified DMG cleanup in {scratch}: {error}") from error


def distribution_layout(mount):
    required = {"Lurker.app", "Applications", ".background", ".DS_Store"}
    optional = {".fseventsd", ".Trashes", ".Spotlight-V100", ".HFS+ Private Directory Data\r"}
    names = set(os.listdir(mount))
    if not required <= names <= required | optional:
        raise ValueError("missing or unexpected DMG top-level entry")
    for name in ("Lurker.app", ".background"):
        if not stat.S_ISDIR((mount / name).lstat().st_mode):
            raise ValueError(f"DMG {name} is not a real directory")
    if os.readlink(mount / "Applications") != "/Applications":
        raise ValueError("DMG Applications link differs from /Applications")
    if set(os.listdir(mount / ".background")) != {"background.tiff", "Install Lurker.txt"}:
        raise ValueError("unexpected DMG background resources")
    layout = {}
    for name in (".DS_Store", ".background/background.tiff", ".background/Install Lurker.txt"):
        path = mount / name
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_mode & 0o7022
                or not 0 < info.st_size <= 16 * 1024**2):
            raise ValueError(f"unsafe DMG resource {name}")
        layout[name] = {"sha256": sha256_file(path), "bytes": info.st_size}
    if layout[".background/background.tiff"]["sha256"] != ASSETS["assets/macos/dmg-background.tiff"]:
        raise ValueError("DMG background differs from the reviewed distribution")
    (mount / ".background/Install Lurker.txt").read_text(encoding="utf-8")
    return layout


def check_host(identity):
    if ((identity.host_id, identity.system, identity.arch) != ("macos", "Darwin", "arm64")
            or sys.platform != "darwin" or os.uname().machine != "arm64"
            or os.geteuid() == 0 or identity.uid != os.geteuid()):
        raise ValueError("DMG inspection requires the assigned native nonroot arm64 Mac account")


def version_tuple(value):
    if not re.fullmatch(r"[0-9]+(?:\.[0-9]+){1,2}", value):
        raise ValueError(f"invalid macOS system version {value!r}")
    return tuple(map(int, value.split("."))) + (0,) * (2 - value.count("."))


def inspect_package(path: Path, identity: Identity, scratch: Path, *, product_commit=None):
    """Leave the detached copy and audit journal in scratch for installation and evidence."""
    check_host(identity)
    if product_commit is not None:
        digest(product_commit, git=True)
    try:
        directory, info = scratch.lstat(), path.lstat()
        if (scratch != scratch.resolve() or not stat.S_ISDIR(directory.st_mode) or directory.st_mode & 0o077
                or directory.st_uid != identity.uid or os.listdir(scratch)):
            raise ValueError("DMG audit requires an empty private directory")
        if (path != path.resolve() or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or not 0 < info.st_size <= 8 * 1024**3):
            raise ValueError("DMG must be a bounded regular file at its real path")
        sha = sha256_file(path)
        system = command(scratch, "system-version", ["/usr/bin/sw_vers", "-productVersion"]).decode("ascii").strip()
        copy = scratch / "Lurker.app"
        with mounted(path, scratch, sha) as (mount, volume):
            layout = distribution_layout(mount)
            app = mount / "Lurker.app"
            audited, inputs = audit_app(app, product_commit)
            minimum = audited["info"]["LSMinimumSystemVersion"]
            if version_tuple(system) < version_tuple(minimum):
                raise ValueError(f"DMG requires macOS {minimum}, found {system}")
            command(scratch, "verify-mounted-signature", [*VERIFY, str(app)])
            command(scratch, "signing-identity", [CODESIGN, "--display", "--verbose=4", str(app)])
            display = (scratch / "signing-identity/stderr.log").read_text(encoding="utf-8").splitlines()
            if "Signature=adhoc" not in display or "Identifier=org.lurker.desktop" not in display:
                raise ValueError("unexpected Lurker app signing identity")
            shutil.copytree(app, copy, symlinks=True)
            if tree_files(copy, include_empty=True) != audited["files"]:
                raise ValueError("DMG app copy differs from the audited inventory")
        command(scratch, "verify-detached-copy", [*VERIFY, str(copy)])
        if not os.path.samestat(info, path.lstat()) or sha256_file(path) != sha:
            raise ValueError("DMG changed during inspection")
        atomic_json(scratch / "app-audit.json", audited)
        atomic_json(scratch / "result.json", {
            "schema": 1, "valid": True, "detached": True, "retained": False, "sha256": sha, "bytes": info.st_size,
            "source_commit": product_commit, "app": str(copy), "app_audit": str(scratch / "app-audit.json"),
            "products": audited["products"], "backends": inputs["backends"], "layout": layout, "volume": volume,
            "signer": {"scheme": "ad-hoc", "identifier": "org.lurker.desktop", "display": display}})
        # This profile embeds no product revision. Keep producer information separate.
        return {"version": audited["version"], "files": audited["files"], "product_commit": None,
                "native": {"architecture": "arm64", "source_commit": product_commit, "dmg_inputs": inputs}}
    except (OSError, KeyError, TypeError, AttributeError, OverflowError, RecursionError, subprocess.SubprocessError) as error:
        raise ValueError(f"DMG inspection failed: {error}") from error
