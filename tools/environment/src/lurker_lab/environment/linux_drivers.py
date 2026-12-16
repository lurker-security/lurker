"""Fill missing Linux filesystem prerequisites without replacing vendor files."""

from pathlib import Path
import shutil
import subprocess
import tempfile

from lurker_lab.common import linux_kernel
from lurker_lab.common.recipes import prerequisite_scripts
from lurker_lab.common.recipes.component_proof import trusted_path
from lurker_lab.common.records import sha256_file
from .sdk_steps import command


TOOLS = {"ufs": (), "ntfs3": (), "hammer2": ("newfs_hammer2",), "apfs": ("mkapfs",),
         "zfs": ("zfs", "zpool", "zdb", "mount.zfs")}
SYSTEM = "/usr/sbin:/usr/bin:/sbin:/bin"

# Feed bytes through stdin as the login user. Root never opens anything under
# the build tree. A link publishes the checked file only if the name is free.
INSTALL = r"""
PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 022
test "$(cat /var/db/lurker-lab/active/token)" = "$1"
test "$(uname -r)" = "$2"
dir=$(dirname "$3")
mkdir -p "$dir"
temp=$(mktemp "$dir/.lurker-XXXXXXXX")
trap 'rm -f "$temp"' EXIT
cat >"$temp"
test "$(sha256sum <"$temp" | cut -d' ' -f1)" = "$4"
chmod "$5" "$temp"
ln -T "$temp" "$3"
"""


def requirements(row, name):
    observed = row["observed"]
    filename = observed.get("filename", "")
    if name == "ufs" and (filename == "(builtin)" or "/kernel/fs/ufs/" in filename):
        options = observed["boot_configuration"]["options"]
        if options["CONFIG_UFS_FS_WRITE"] == "n":
            row.update(status="blocked", action="Supply writable UFS for this kernel.")
    driver = row["status"] != "ready"
    if driver and (observed["loaded"] or filename == "(builtin)"):
        row["action"] = "Reconcile the active " + name + " module before installing a replacement."
        return False, []
    search = SYSTEM if name == "zfs" else "/usr/local/sbin:/usr/local/bin:" + SYSTEM
    missing = []
    for tool in TOOLS[name]:
        path = shutil.which(tool, path=search)
        if path:
            trusted_path(path)
        else:
            missing.append(tool)
    if missing:
        row.update(status="blocked", action="Supply the native utilities " + ", ".join(missing))
    return driver, missing


def publish(identity, token, source, target, changes):
    parent = target.parent
    while not parent.exists():
        if parent.is_symlink():
            raise ValueError(f"Broken installation link at {parent}")
        parent = parent.parent
    trusted_path(parent)
    digest = sha256_file(source)
    if target.is_symlink() or target.exists():
        trusted_path(target)
        if not target.is_symlink() and target.is_file() and sha256_file(target) == digest:
            return
        raise ValueError(f"Preserve existing {target} and reconcile its version")
    mode = "0644" if target.suffix == ".ko" else "0755"
    with source.open("rb") as data:
        subprocess.run([identity.sudo, "-n", "/bin/sh", "-ec", INSTALL, "install",
                        token, identity.release, target, digest, mode], stdin=data, check=True, timeout=60)
    changes.append({"id": "linux-driver." + target.name, "owner": "root", "path": str(target),
                    "sha256": digest, "status": "ready"})


def compiler_environment(identity, environment, scratch):
    # Leap's default GCC is 15. Kbuild invokes "gcc" even when CC is set
    # in the environment. Keep the kernel compiler local to this build.
    if identity.host_id == "opensuse":
        config = Path("/lib/modules") / identity.release / "build/.config"
        if any(line.startswith("CONFIG_GCC_VERSION=13") for line in config.read_text().splitlines()):
            compiler = Path("/usr/bin/gcc-13")
            trusted_path(compiler)
            (scratch / "gcc").symlink_to(compiler)
            return environment | {"CC": str(compiler), "PATH": f"{scratch}:" + environment["PATH"]}
    return environment


def install(name, driver, missing, host, identity, roots, source, environment, token, job, changes):
    script = "fs-module" if name in ("ufs", "ntfs3") else name
    builder = prerequisite_scripts(source) / f"build-linux-{script}.py"
    with tempfile.TemporaryDirectory(dir=roots["temp_root"], prefix=f"{name}-") as scratch:
        output = Path(scratch) / "output"
        args = [host.tools["python"], builder, "--output", output, "--cache", Path(roots["cache_root"]) / "downloads",
                "--jobs", str(host.build_jobs)]
        if script == "fs-module":
            args.extend(["--filesystem", name])
        command("build-linux-" + name, args, compiler_environment(identity, environment, Path(scratch)), job)
        if driver:
            cohort = Path("/lib/modules") / identity.release / "updates/lurker"
            modules = ("spl", "zfs") if name == "zfs" else (name,)
            for module in modules:
                path = output / "modules" / (module + ".ko")
                actual, version = (subprocess.check_output(["modinfo", "-F", field, path], text=True,
                                                          env=environment, timeout=30).strip()
                                   for field in ("name", "vermagic"))
                if actual != module or not linux_kernel.matching_release(version, identity.release):
                    raise ValueError(f"Unexpected module identity for {path.name}")
                publish(identity, token, path, cohort / path.name, changes)
            subprocess.run([identity.sudo, "-n", "/bin/sh", "-ec",
                            'umask 022; PATH=/usr/sbin:/usr/bin:/sbin:/bin; exec depmod -a "$1"',
                            "depmod", identity.release], check=True, timeout=180)
        for tool in missing:
            directory = Path("/usr/sbin" if name == "zfs" else "/usr/local/sbin")
            publish(identity, token, output / "sbin" / tool, directory / tool, changes)


def prepare(host, identity, roots, source, environment, owner, job, rows):
    """Only Apply supplies a checkout. Verify and Doctor just inspect the cohort."""
    changes, errors = [], {}
    headers = any(r["id"] == "kernel.matching-headers" and r["status"] == "ready" for r in rows)
    for row in rows:
        name = row["id"].removeprefix("kernel.module.")
        if name not in TOOLS:
            continue
        try:
            driver, missing = requirements(row, name)
            if source and headers and (driver or missing):
                install(name, driver, missing, host, identity, roots, source, environment, owner["token"], job, changes)
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
            errors[row["id"]] = str(error)
    if changes:
        rows = linux_kernel.probe(identity, job)
        for row in rows:
            name = row["id"].removeprefix("kernel.module.")
            if name in TOOLS and row["id"] not in errors:
                requirements(row, name)
    for row in rows:
        if row["id"] in errors:
            row.update(status="blocked", action=errors[row["id"]])
    return changes, rows
