"""Admit a standalone FreeBSD or DragonFly PKG without building or installing it."""

import lzma
from pathlib import Path
import re
import subprocess
import tarfile

from .desktop_assets import verify_desktop
from lurker_lab.common.records import sha256_file
from lurker_lab.common.recipes.filesystem_delivery import FREEBSD_BINARY
from lurker_lab.common.recipes.release_profile import BACKENDS as RELEASE_BACKENDS, BSD_FILESYSTEM_TOOLS, TCPLAY_LIBRARY
from lurker_lab.common.recipes.pkg_inputs import PKG, administrator_file, dependency_paths
from lurker_lab.common.formats.pkg_package import inspect_pkg
from .portable_pkg_archive import BACKENDS, CRYPTO, LICENSES, METADATA, PROVENANCE, read_payload
from lurker_lab.suites.schema import digest, fields
from lurker_lab.common.formats.unix_stage import MANIFEST, PRODUCTS, resolve_bundled_dependency


TARGETS = {"freebsd": ("FreeBSD", "amd64"), "dragonflybsd": ("DragonFly", "x86_64")}
HOST_TOOLS = {
    "FreeBSD": {"geli", "mdconfig", "mount", "mount_fusefs", "newfs", "pefs", "umount"},
    "DragonFly": {"cryptsetup", "dmsetup", "fstyp", "kldload", "mount", "mount_msdos", "newfs",
                  "newfs_hammer2", "newfs_msdos", "tcplay", "umount", "vnconfig"},
}


def _check_products(identity, metadata, needed, resolve, product_commit):
    manifest = metadata[MANIFEST]
    inventory = manifest["files"]
    freebsd = identity.system == "FreeBSD"
    selected = RELEASE_BACKENDS[identity.host_id]
    if (type(manifest["schema"]) is not int or manifest["schema"] != 1
            or sorted(manifest["selected_backends"]) != sorted(selected) or not manifest["desktop_runtime"]):
        raise ValueError("PKG lacks the required desktop and backend profile")
    rust = metadata[PROVENANCE + "rust-binaries.json"]
    notices = metadata[LICENSES + "rust/packages.json"]
    for record in (manifest, rust):
        if (record["os"], record["architecture"]) != (identity.system, identity.arch):
            raise ValueError("embedded PKG platform differs from the target")
    revisions = {digest(record["source_commit"], git=True) for record in (manifest, rust, notices)
                 if record.get("source_commit") is not None}
    for revision in re.findall(r"\bSource: ([0-9a-f]+)\b", metadata["+COMPACT_MANIFEST"].get("desc", "")):
        revisions.add(digest(revision, git=True))
    if len(revisions) > 1 or (revisions and product_commit is not None and product_commit not in revisions):
        raise ValueError("conflicting PKG product revisions")

    def subtree(prefix):
        return {name[len(prefix):]: record for name, record in inventory.items() if name.startswith(prefix)}

    if (rust["backend"] != "binaries" or not notices["packages"] or sorted(notices["products"]) != sorted(PRODUCTS)
            or rust["rust_notices"]["files"] != subtree(LICENSES + "rust/")):
        raise ValueError("PKG Rust notices differ from the shipped product inventory")
    for product in PRODUCTS:
        if rust["files"][product]["sha256"] != inventory["bin/" + product]["sha256"]:
            raise ValueError("PKG product differs from Rust provenance: " + product)
    executables = {"bin/" + name for name in PRODUCTS}
    scripts, libraries = set(), set()
    license_roots = (LICENSES + "rust/",)
    if freebsd:
        crypto = metadata[CRYPTO + "manifest.json"]
        if (crypto["os"], crypto["architecture"]) != (identity.system, identity.arch):
            raise ValueError("embedded PKG platform differs from the target")
        for backend in ("cryfs", "gocryptfs"):
            record = metadata[PROVENANCE + backend + ".json"]
            licenses = subtree(LICENSES + backend + "/")
            if (record["backend"] != backend or record["sha256"] != inventory[BACKENDS + backend]["sha256"]
                    or not licenses or record["license_files"] != {k: v["sha256"] for k, v in licenses.items()}
                    or (backend == "cryfs" and record["patches"] != {})):
                raise ValueError("PKG backend or notices differ from provenance: " + backend)
        if crypto["backend"] != "cryptomator" or set(crypto["files"]) != subtree(CRYPTO).keys() - {"manifest.json"}:
            raise ValueError("PKG Cryptomator inventory is incomplete")
        for name, expected in crypto["files"].items():
            record = inventory[CRYPTO + name]
            if isinstance(expected, str):
                record = inventory[resolve(CRYPTO + name)]["sha256"]
            if record != expected:
                raise ValueError("PKG Cryptomator file differs from provenance: " + name)
        engine = "lurker-veracrypt-bsd"
        proof = metadata[PROVENANCE + "veracrypt-bsd/bsd-veracrypt-source.json"]
        required = {"licenses/VeraCrypt.txt", "licenses/wxWidgets.txt", "licenses/wxWidgets-LGPL.txt"}
        if (proof["binary_sha256"] != inventory[BACKENDS + engine]["sha256"]
                or not {"README.md", "lurker_shutdown"} <= subtree("share/lurker/host-setup/freebsd/").keys()):
            raise ValueError("PKG lacks verified FreeBSD VeraCrypt or shutdown materials")
        license_root = LICENSES + "veracrypt-bsd/"
        if not (required | {engine}) <= proof["files"].keys():
            raise ValueError("PKG lacks private VeraCrypt files or notices")
        for name, expected in proof["files"].items():
            path = license_root + name[len("licenses/"):] if name.startswith("licenses/") else BACKENDS + name
            if inventory[path]["sha256"] != expected:
                raise ValueError("PKG private VeraCrypt file differs from provenance: " + name)
        libraries = {BACKENDS + name for name in proof["files"] if name.startswith("lib/")}
        license_roots += (license_root, LICENSES + "cryfs/", LICENSES + "gocryptfs/",
                          LICENSES + "freebsd-guardian/", "share/lurker/sources/freebsd-guardian/")
        guardian = metadata[PROVENANCE + "freebsd-guardian.json"]
        if (guardian["guardian_protocol"] != "freebsd-lkl-guardian-5"
                or inventory[FREEBSD_BINARY]["sha256"] != guardian["binary_sha256"]):
            raise ValueError("The FreeBSD filesystem guardian does not match its record")
        executables.update({FREEBSD_BINARY, BACKENDS + engine, BACKENDS + "cryfs",
                            BACKENDS + "gocryptfs", CRYPTO + "runtime/bin/java"})
        scripts.add(CRYPTO + "lurker-cryptomator")
    elif manifest["host_tools"].get("tcplay") != "/sbin/tcplay" or manifest.get("bundled_artifacts"):
        raise ValueError("DragonFly requires the system tcplay program")
    if not executables <= needed.keys() or any(
            inventory[name].get("executable") is not True for name in executables | scripts):
        raise ValueError("PKG lacks native products, engines or private Java runtime")
    common = {LICENSES + name for name in (
        "LURKER-LICENSE", "fonts/InterTight-OFL.txt", "fonts/JetBrainsMono-OFL.txt", "fonts/README.md")}
    if not common <= inventory.keys():
        raise ValueError("PKG lacks Lurker or font license files")
    allowed = common | (METADATA & metadata.keys())
    allowed.update(verify_desktop(inventory))
    if "share/lurker/lurker_runtime" in inventory:
        allowed.add("share/lurker/lurker_runtime")
    if not libraries <= needed.keys():
        raise ValueError("PKG private libraries must be native ELF files")
    if freebsd:
        allowed.update({"share/lurker/host-setup/freebsd/README.md", "share/lurker/host-setup/freebsd/lurker_shutdown"})
    else:
        allowed -= {PROVENANCE + "cryfs.json", PROVENANCE + "gocryptfs.json", CRYPTO + "manifest.json",
                    PROVENANCE + "freebsd-guardian.json", PROVENANCE + "veracrypt-bsd/bsd-veracrypt-source.json"}
    for path, file in inventory.items():
        if (freebsd and path.startswith(CRYPTO)) or path in executables or path in libraries:
            continue
        if (path not in allowed and not path.startswith(license_roots)
                or file.get("executable") is not False):
            raise ValueError("unexpected PKG file or executable: " + path)
    return next(iter(revisions), None)


def _check_dependencies(manifest, needed, resolve):
    system = manifest["os"]
    loader = "/libexec/ld-elf.so." + ("1" if system == "FreeBSD" else "2")
    observed = set()
    for item in manifest["native_dependencies"]:
        fields(item, "file bundled dependencies")
        names = set()
        for dep in item["dependencies"]:
            path, name = dep["path"], dep["name"]
            expected = digest(dep["sha256"])
            if dep["bundled"] is True:
                target = resolve(path)
                if target not in needed or manifest["files"][target]["sha256"] != expected:
                    raise ValueError("PKG private dependency digest mismatch: " + path)
            elif dep["bundled"] is False:
                if name == loader:
                    if path != loader:
                        raise ValueError("invalid PKG runtime loader path")
                elif (system, name, path) == ("DragonFly", "libpthread.so.0", "/usr/lib/thread/libthread_xu.so.2"):
                    # The base pthread link resolves here. _check_host verifies
                    # the canonical file's ownership and digest before install.
                    pass
                elif (not re.fullmatch(r"/(?:lib|usr/lib(?:/gcc[0-9]+)?|usr/local/lib)/[A-Za-z0-9_+.-]+", path)
                      or not name.startswith("lib") or not Path(path).name.startswith(name)):
                    raise ValueError("invalid PKG host library path: " + path)
            else:
                raise ValueError("invalid PKG dependency ownership flag")
            if name == loader and dep["bundled"]:
                raise ValueError("PKG cannot bundle the runtime loader")
            if name in names:
                raise ValueError("duplicate PKG binary dependency: " + name)
            names.add(name)
        if item["bundled"] is True:
            file = resolve(item["file"])
            if file in observed or file not in needed or names != set(needed[file]):
                raise ValueError("PKG dependency inventory differs from ELF: " + file)
            observed.add(file)
        elif item["bundled"] is not False:
            raise ValueError("invalid PKG binary ownership flag")
    if observed != needed.keys():
        raise ValueError("PKG dependency inventory omits an ELF file")
    tools = dict(manifest["host_tools"])
    for path in BSD_FILESYSTEM_TOOLS.get(system, ()):
        if tools.pop(Path(path).name, None) != path:
            raise ValueError("Missing native filesystem tool " + path)
    if set(tools) != HOST_TOOLS[system] or any(
            path not in {"/sbin/" + name, "/usr/sbin/" + name, "/usr/local/sbin/" + name}
            for name, path in tools.items()):
        raise ValueError("PKG host tools differ from the native profile")


def _query(*argv):
    result = subprocess.run(argv, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin",
                                       "LC_ALL": "C"}, stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
    if result.returncode or result.stderr or not 0 < len(result.stdout) <= 1024**2:
        raise ValueError(f"PKG runtime query failed for {argv!r}: {result.stderr[:512]!r}")
    return result.stdout.decode().strip()


def _check_host(manifest, native):
    for tool in (PKG, "/sbin/sysctl"):
        administrator_file(tool)
    for key in ("abi", "altabi"):
        if _query(PKG, "config", key.upper()) != native[key]:
            raise ValueError("PKG target differs from native " + key)
    release = _query("/sbin/sysctl", "-n", "kern.osreldate")
    if release != native["osreldate"]:
        raise ValueError("PKG kernel cohort differs from the native installer requirement")
    for item in manifest["native_dependencies"]:
        for dep in item["dependencies"]:
            if dep["bundled"] is False and str(Path(dep["path"]).resolve(strict=True)) != dep["path"]:
                raise ValueError("PKG external library path is not canonical: " + dep["path"])
    # This checks the external library digests and ownership, desktop libraries,
    # sudo, the FreeBSD FUSE3 library and PEFS module before any installation.
    if native["system"] == "DragonFly":
        library = manifest["host_libraries"]["tcplay"]
        if library["path"] != TCPLAY_LIBRARY:
            raise ValueError("DragonFly requires the system tcplay library")
        administrator_file(TCPLAY_LIBRARY, digest(library["sha256"]))
    paths = dependency_paths(manifest, native["system"])
    owners, dependencies = {}, {}
    for path in sorted(paths):
        owner = _query(PKG, "which", "-q", path)
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_+.,-]*", owner):
            raise ValueError("invalid PKG runtime owner for " + path)
        name, version, origin = _query(PKG, "query", "%n\t%v\t%o", owner).split("\t")
        if owner != name + "-" + version or name not in native["dependencies"]:
            raise ValueError("undeclared PKG runtime owner for " + path)
        record = {"origin": origin, "version": version}
        if record != native["dependencies"][name]:
            raise ValueError("installed PKG dependency differs: " + name)
        owners[path], dependencies[name] = name, record
    if dependencies != native["dependencies"]:
        raise ValueError("PKG declares unrelated dependencies")
    if native["system"] == "FreeBSD":
        if any(owners.get(path) != "pefs-kmod" for path in ("/usr/local/sbin/pefs", "/boot/modules/pefs.ko")):
            raise ValueError("PEFS utility and module require one pefs-kmod package")
        annotations = _query(PKG, "query", "%At\t%Av", "pefs-kmod").splitlines()
        if [line for line in annotations if line.startswith("FreeBSD_version\t")] != ["FreeBSD_version\t" + release]:
            raise ValueError("PEFS module differs from the running kernel cohort")


def inspect_package(path, identity, scratch, *, product_commit=None):
    """Verify the supplied file, then check its runtime on the assigned worker."""
    if TARGETS.get(identity.host_id) != (identity.system, identity.arch):
        raise ValueError("PKG requires a matching FreeBSD or DragonFly target")
    try:
        metadata, files, needed, members, directories = read_payload(path)
        compact, manifest = metadata["+COMPACT_MANIFEST"], metadata[MANIFEST]
        native = {"abi": compact["abi"], "altabi": compact["arch"], "system": identity.system,
                  "osreldate": compact["annotations"][identity.system + "_version"], "dependencies": compact["deps"]}
        version = compact["version"]
        inspect_pkg(path, sha256_file(path), files, version, **native)
        if "flatsize" in compact:
            size = sum(m.size + len(m.linkname.encode()) for m in members.values())
            if type(compact["flatsize"]) is not int or compact["flatsize"] != size:
                raise ValueError("PKG flat size differs from its native payload")

        def resolve(value):
            return resolve_bundled_dependency(value, members, directories)

        commit = _check_products(identity, metadata, needed, resolve, product_commit)
        _check_dependencies(manifest, needed, resolve)
        _check_host(manifest, native)
        return {"version": version, "files": files, "native": native, "product_commit": commit}
    except KeyError as error:
        raise ValueError(f"missing PKG field or file: {error}") from error
    except (AttributeError, TypeError, RecursionError, EOFError, OSError, lzma.LZMAError,
            tarfile.TarError, subprocess.SubprocessError) as error:
        raise ValueError(f"invalid PKG or unavailable native runtime: {error}") from error
