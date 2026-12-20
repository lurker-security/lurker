"""Bind Gentoo UFS write settings to the native kernel package files."""

import gzip
import hashlib
import os
from pathlib import Path
import re
import subprocess

from lurker_lab.common.records import sha256_file
from lurker_lab.common.recipes.component_proof import trusted_path
from .gentoo_database import contents_records


def gentoo_ufs_write_support(release, selected, boot):
    unknown = {"status": "unknown", "reason": "no matching Portage module and running configuration proof"}
    write = boot.get("options", {}).get("CONFIG_UFS_FS_WRITE")
    if re.fullmatch(r"[A-Za-z0-9_.+-]+", release) is None or write not in ("n", "y"):
        return unknown
    cohort = Path("/lib/modules") / release
    try:
        module = Path(selected["filename"])
        expected = (cohort / "kernel/fs/ufs").resolve(strict=True)
        if module.resolve(strict=True).parent != expected or module.name not in ("ufs.ko", "ufs.ko.xz", "ufs.ko.zst", "ufs.ko.gz"):
            return unknown
        portageq = Path("/usr/bin/portageq")
        trusted_path(portageq)
        trusted_path(module)
        if sha256_file(module) != selected["sha256"]:
            return unknown
        owners = subprocess.check_output([str(portageq), "owners", "/", str(module)], stderr=subprocess.DEVNULL,
                                         timeout=20, text=True, env=dict(os.environ, LC_ALL="C")).splitlines()
        if len(owners) != 2 or not re.fullmatch(r"sys-kernel/gentoo-kernel(?:-bin)?-[0-9][A-Za-z0-9_.+-]*", owners[0]):
            return unknown
        package, registered = owners[0], Path(owners[1].strip())
        if registered.resolve(strict=True) != module.resolve(strict=True):
            return unknown
        manifest = Path("/var/db/pkg") / package / "CONTENTS"
        trusted_path(manifest)
        with manifest.open("rb") as stream:
            records = contents_records(stream.read(32 * 1024**2 + 1))
        config_link = cohort.resolve(strict=True) / "config"
        config_target = records[str(config_link).lstrip("/")]["symlink"]
        if str(config_link.readlink()) != config_target or config_link.lstat().st_uid != 0:
            return unknown
        config_record = Path(os.path.normpath(config_link.parent / config_target))
        if not config_record.is_relative_to("/usr/src") or config_record.name != ".config":
            return unknown
        with gzip.open("/proc/config.gz", "rb") as stream:
            config = stream.read(2 * 1024**2 + 1)
        with module.open("rb") as stream:
            module_md5 = hashlib.file_digest(stream, lambda: hashlib.md5(usedforsecurity=False)).hexdigest()
        if (len(config) > 2 * 1024**2 or records[str(registered).lstrip("/")]["md5"] != module_md5
                or records[str(config_record).lstrip("/")]["md5"] != hashlib.md5(config, usedforsecurity=False).hexdigest()):
            return unknown
        return {"status": "disabled" if write == "n" else "configured", "package": package,
                "module_sha256": selected["sha256"], "configuration_sha256": hashlib.sha256(config).hexdigest()}
    except (OSError, ValueError, EOFError, KeyError, TypeError, subprocess.SubprocessError):
        return unknown
