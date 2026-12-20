"""Observe installed package bytes without following payload directory links."""


def observe_files(expected, root="/", layout="linux"):
    # Keep the function self-contained so the fixed root transaction can use it.
    import hashlib
    import os
    from pathlib import PurePosixPath
    import stat

    if layout == "linux":
        prefix = "usr/"
        public = {"usr/bin/lurker", "usr/bin/lurker-desktop", "usr/lib/tmpfiles.d/lurker.conf"}
        private = ("usr/lib/lurker",)
    elif layout in {"pkg", "netbsd", "openbsd"}:
        prefix = "usr/pkg/" if layout == "netbsd" else "usr/local/"
        public = {prefix + "bin/" + name for name in ("lurker", "lurker-helper", "lurker-desktop")}
        private = (prefix + "libexec/lurker", prefix + "share/lurker")
    else:
        raise ValueError("unknown installed package layout")
    # This verifier is embedded in isolated administrator scripts. Only the
    # exact desktop files are ours, never their shared parent directories.
    app_id = "io.lurker.desktop"
    public.add(prefix + "share/applications/" + app_id + ".desktop")
    theme = prefix + "share/icons/hicolor/"
    public.add(theme + "scalable/apps/" + app_id + ".svg")
    for size in ("16x16", "22x22", "24x24", "32x32", "48x48", "64x64", "96x96",
                 "128x128", "256x256", "512x512", "512x512@2"):
        public.add(theme + size + "/apps/" + app_id + ".png")
    if not isinstance(expected, dict) or not expected or len(expected) > 250000:
        raise ValueError("installed inventory must be nonempty and bounded")
    directories, files = {}, {}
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
        parent, _, leaf = name.rpartition("/")
        files.setdefault(parent, {})[leaf] = record
        for directory in path.parents:
            if not directory.parts:
                continue
            ancestor, _, child = str(directory).rpartition("/")
            directories.setdefault(ancestor, set()).add(child)
    missing, changed, unsafe, unexpected = set(expected), [], [], []
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    count = 0

    def check_file(parent, descriptor, leaf, record):
        name = parent + "/" + leaf
        try:
            info = os.stat(leaf, dir_fd=descriptor, follow_symlinks=False)
        except FileNotFoundError:
            return
        if info.st_uid != 0:
            unsafe.append(name)
        try:
            if "symlink" in record:
                if not stat.S_ISLNK(info.st_mode) or os.readlink(leaf, dir_fd=descriptor) != record["symlink"]:
                    changed.append(name)
            elif not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                changed.append(name)
            else:
                with os.fdopen(os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=descriptor), "rb") as stream:
                    opened = os.fstat(stream.fileno())
                    if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                        raise ValueError("installed file changed during observation")
                    actual = hashlib.file_digest(stream, "sha256").hexdigest()
                expected_mode = ((0o555 if record["executable"] else 0o444) if layout == "openbsd"
                                 else (0o755 if record["executable"] else 0o644))
                if stat.S_IMODE(info.st_mode) != expected_mode:
                    unsafe.append(name)
                if actual != record["sha256"]:
                    changed.append(name)
        except FileNotFoundError:
            return
        missing.remove(name)

    def walk(name, descriptor):
        nonlocal count
        info = os.fstat(descriptor)
        if info.st_uid != 0 or info.st_mode & 0o022:
            unsafe.append(name or "/")
        expected_files = files.get(name, {})
        children = directories.get(name, set())
        for leaf, record in sorted(expected_files.items()):
            check_file(name, descriptor, leaf, record)
        # Inspect private directories for extras, even when an extra is empty.
        if any(name == prefix or name.startswith(prefix + "/") for prefix in private):
            with os.scandir(descriptor) as entries:
                for entry in entries:
                    count += 1
                    if count > 250000:
                        raise ValueError("installed private inventory exceeds its limit")
                    if entry.name not in expected_files and entry.name not in children:
                        unexpected.append(name + "/" + entry.name)
        for leaf in sorted(children):
            child = name + "/" + leaf if name else leaf
            try:
                opened = os.open(leaf, flags, dir_fd=descriptor)
            except FileNotFoundError:
                continue
            except OSError:
                unsafe.append(child)
                continue
            try:
                walk(child, opened)
            finally:
                os.close(opened)

    descriptor = os.open(root, flags)
    try:
        walk("", descriptor)
    finally:
        os.close(descriptor)
    return {"schema": 1, "bytes_match": not (missing or changed or unexpected), "admin_owned": not unsafe,
            "expected_files": len(expected), "missing": sorted(missing), "changed": sorted(changed),
            "unsafe": sorted(set(unsafe)), "unexpected": sorted(unexpected)}
