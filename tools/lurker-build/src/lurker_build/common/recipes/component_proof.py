"""Match protected build inputs to the executable currently on the host."""

from pathlib import Path

from lurker_build.common.records import read_json, sha256_file
import stat


def trusted_path(path):
    path = Path(path)
    for value in [path, *path.parents]:
        info = value.lstat()
        if info.st_uid != 0 or (not stat.S_ISLNK(info.st_mode) and info.st_mode & 0o022):
            raise ValueError(f"unsafe administrator-owned path: {value}")
        if stat.S_ISLNK(info.st_mode):
            trusted_path(value.resolve(strict=True))


COMPONENTS = {
    ("linux-ufs2", "fuse-ufs"): ("/usr/local/bin/fuse-ufs", "lab-inputs.json", "binary_sha256"),
    ("freebsd-guardian", "lklfuse"): ("/usr/local/sbin/lklfuse-host-guardian", "kernel-inputs.json", "base_binary_sha256"),
}
SHARE = Path("/srv/build/lurker/protected")


def observe_installation(role, binary):
    target, proof, field = COMPONENTS[role, binary]
    executable = Path(target)
    if not executable.is_file():
        return None
    trusted_path(executable)
    checksum = sha256_file(executable)
    root = SHARE / role
    # Independently supplied proofs can live beside the binary or in the
    # component directory. Also accept a content-addressed package directory.
    candidates = [executable.resolve().parent / proof, root / proof, *sorted(root.glob("*/" + proof))]
    for path in dict.fromkeys(candidates):
        if not path.is_file():
            continue
        trusted_path(path)
        if read_json(path).get(field) != checksum:
            continue
        directory = path.parent
        companions = (("retained-prerequisites.patch", "fragment-boundary.patch")
                      if role == "linux-ufs2" else ("host-tool.json",))
        for name in companions:
            trusted_path(directory / name)
        manifest = directory / ".installation.json"
        if manifest.exists():
            trusted_path(manifest)
            data = read_json(manifest)
            if (data["role"] != role or data["binary"] != binary
                    or data["files"][binary]["sha256"] != checksum
                    or sha256_file(manifest) != directory.name):
                raise ValueError("protected component manifest differs from the installed executable")
            for name, entry in data["files"].items():
                relative = Path(name)
                if relative.is_absolute() or ".." in relative.parts:
                    raise ValueError("unsafe protected component path")
                source = directory / relative
                trusted_path(source)
                if (source.is_symlink() or not source.is_file() or source.stat().st_size != entry["bytes"]
                        or sha256_file(source) != entry["sha256"]):
                    raise ValueError("protected component file differs from its manifest")
        else:
            manifest = path
        return {"role": role, "path": target, "sha256": checksum, "manifest": str(manifest),
                "artifact": sha256_file(manifest)}
    return None
