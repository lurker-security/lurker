"""Check a staged folder engine against its selected source and dependency lock."""

import hashlib

from lurker_build.common.validation import evidence_path


def verify_patches(release, name, system, manifest, read):
    if "qualification_only" in manifest:
        raise ValueError("qualification-only folder artifacts cannot be staged: " + name)
    paths = list(release[name]["patches"].get(system, []))
    if name == "gocryptfs" and system in ("Darwin", "DragonFly"):
        paths.append(release["go_fuse"]["patches"][system])
    patches = {path: hashlib.sha256(read("lurker/" + evidence_path(path))).hexdigest() for path in paths}
    if (manifest.get("patches", {}) != patches
            or any(release["patch_sha256"][path] != value for path, value in patches.items())):
        raise ValueError("folder artifact patch provenance differs from exact source: " + name)


def verify_source(release, name, system, manifest, read):
    engine = release[name]
    if (manifest.get("source") != engine["url"] or manifest.get("revision") != engine["revision"]
            or manifest.get("tree") != engine["tree"]):
        raise ValueError("folder artifact differs from the selected source: " + name)
    verify_patches(release, name, system, manifest, read)
    if name == "cryfs" and system in ("Darwin", "Linux"):
        lock = hashlib.sha256(read("lurker/native/folder/cryfs/conan.lock")).hexdigest()
        if (manifest.get("conan") != release["conan"] or manifest.get("dependencies", {}).get("conan.lock") != lock
                or manifest.get("license_files", {}).get("conan.lock") != lock):
            raise ValueError("CryFS build differs from the selected Conan lock")
    if name == "gocryptfs" and system == "Darwin":
        fuse = release["go_fuse"]
        if manifest.get("go_fuse_revision") != fuse["revision"] or manifest.get("go_fuse_tree") != fuse["tree"]:
            raise ValueError("gocryptfs differs from the selected go-fuse source")
