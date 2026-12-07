"""Observe installed package bytes without following payload directory links."""


def observe_files(expected, root="/", layout="linux"):
    # Keep the function self-contained so the fixed root transaction can use it.
    import hashlib
    import os
    from pathlib import PurePosixPath
    import stat

    if layout == "linux":
        public = {"usr/bin/lurker", "usr/bin/lurker-desktop", "usr/share/applications/io.lurker.desktop.desktop", "usr/share/pixmaps/lurker.png"}
        private = ("usr/lib/lurker",)
    elif layout in {"pkg", "netbsd", "openbsd"}:
        prefix = "usr/pkg/" if layout == "netbsd" else "usr/local/"
        public = {prefix + "bin/" + name for name in ("lurker", "lurker-helper", "lurker-desktop")}
        private = (prefix + "libexec/lurker", prefix + "share/lurker")
    else:
        raise ValueError("unknown installed package layout")
    if not isinstance(expected, dict) or not expected or len(expected) > 250000:
        raise ValueError("installed inventory must be nonempty and bounded")
    directories = set()
    for name, record in expected.items():
        path = PurePosixPath(name)
        if str(path) != name or path.is_absolute() or any(part in {".", "..", ""} for part in name.split("/")):
            raise ValueError("installed inventory contains an unsafe path")
        if name not in public and not any(name.startswith(prefix + "/") for prefix in private):
            raise ValueError("installed inventory contains an unrelated system path")
        if not isinstance(record, dict):
            raise ValueError("installed file expectation is not a record")
        if set(record) == {"symlink"}:
            if not isinstance(record["symlink"], str) or not record["symlink"] or "\x00" in record["symlink"]:
                raise ValueError("invalid installed symlink expectation")
        elif (set(record) != {"sha256", "executable"} or type(record["executable"]) is not bool
              or not isinstance(record["sha256"], str) or len(record["sha256"]) != 64
              or any(char not in "0123456789abcdef" for char in record["sha256"])):
            raise ValueError("invalid installed regular file expectation")
        directories.update(str(parent) for parent in path.parents if str(parent) != ".")
    descriptors, missing, changed, unsafe, unexpected = {}, [], [], [], []
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        descriptors[""] = os.open(root, flags)
        root_info = os.fstat(descriptors[""])
        if root_info.st_uid != 0 or root_info.st_mode & 0o022:
            unsafe.append("/")
        for name in sorted(directories, key=lambda item: (item.count("/"), item)):
            parent, _, leaf = name.rpartition("/")
            if parent not in descriptors:
                continue
            try:
                descriptor = os.open(leaf, flags, dir_fd=descriptors[parent])
            except FileNotFoundError:
                continue
            except OSError:
                unsafe.append(name)
                continue
            descriptors[name] = descriptor
            info = os.fstat(descriptor)
            if info.st_uid != 0 or info.st_mode & 0o022:
                unsafe.append(name)
        for name, record in sorted(expected.items()):
            parent, _, leaf = name.rpartition("/")
            if parent not in descriptors:
                missing.append(name)
                continue
            descriptor = descriptors[parent]
            try:
                info = os.stat(leaf, dir_fd=descriptor, follow_symlinks=False)
                if info.st_uid != 0:
                    unsafe.append(name)
                if "symlink" in record:
                    if not stat.S_ISLNK(info.st_mode) or os.readlink(leaf, dir_fd=descriptor) != record["symlink"]:
                        changed.append(name)
                    continue
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    changed.append(name)
                    continue
                with os.fdopen(os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=descriptor), "rb") as stream:
                    opened = os.fstat(stream.fileno())
                    if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                        raise ValueError("installed file changed during observation")
                    actual = hashlib.file_digest(stream, "sha256").hexdigest()
                mode = stat.S_IMODE(info.st_mode)
                expected_mode = ((0o555 if record["executable"] else 0o444) if layout == "openbsd"
                                 else (0o755 if record["executable"] else 0o644))
                if mode != expected_mode:
                    unsafe.append(name)
                if actual != record["sha256"]:
                    changed.append(name)
            except FileNotFoundError:
                missing.append(name)
        # Inspect every private directory, including empty directories and extras.
        count = 0
        for name, descriptor in descriptors.items():
            if not any(name == prefix or name.startswith(prefix + "/") for prefix in private):
                continue
            with os.scandir(descriptor) as entries:
                for entry in entries:
                    count += 1
                    if count > 250000:
                        raise ValueError("installed private inventory exceeds its limit")
                    child = name + "/" + entry.name
                    if child not in expected and child not in directories:
                        unexpected.append(child)
        return {"schema": 1, "bytes_match": not (missing or changed or unexpected), "admin_owned": not unsafe,
                "expected_files": len(expected), "missing": sorted(missing), "changed": sorted(changed),
                "unsafe": sorted(set(unsafe)), "unexpected": sorted(unexpected)}
    finally:
        for descriptor in descriptors.values():
            os.close(descriptor)
