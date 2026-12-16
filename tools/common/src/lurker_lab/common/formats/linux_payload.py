"""Validate the fixed Linux installed payload before native package inspection."""

from lurker_lab.common.validation import digest, evidence_path, fields


PUBLIC = {"usr/bin/lurker", "usr/bin/lurker-desktop", "usr/share/applications/io.lurker.desktop.desktop", "usr/share/pixmaps/lurker.png"}


def validate_files(files):
    if not isinstance(files, dict) or not files:
        raise ValueError("candidate expectation requires a nonempty file inventory")
    for name, record in files.items():
        evidence_path(name)
        if not isinstance(record, dict):
            raise ValueError("candidate file expectation must be a record")
        if set(record) == {"symlink"}:
            if not isinstance(record["symlink"], str) or not record["symlink"] or "\x00" in record["symlink"]:
                raise ValueError("candidate symlink expectation is invalid")
        else:
            fields(record, "sha256 executable")
            digest(record["sha256"])
            if type(record["executable"]) is not bool:
                raise ValueError("candidate executable expectation must be a boolean")
    if any(not (name.startswith("usr/lib/lurker/") or name in PUBLIC) for name in files):
        raise ValueError("candidate expectation includes an unrelated system path")
    required = PUBLIC | {"usr/lib/lurker/bin/" + name for name in ("lurker", "lurker-helper", "lurker-desktop")} | {"usr/lib/lurker/share/lurker/manifest.json"}
    if not required.issubset(files):
        raise ValueError("candidate expectation omits required product or integration files")
    for name in ("lurker", "lurker-desktop"):
        if files["usr/bin/" + name] != {"symlink": "../lib/lurker/bin/" + name}:
            raise ValueError("candidate public launcher expectation differs from the fixed layout")
    for name in ("lurker", "lurker-helper", "lurker-desktop"):
        if files["usr/lib/lurker/bin/" + name].get("executable") is not True:
            raise ValueError("candidate product expectation requires an executable regular file")
    return files
