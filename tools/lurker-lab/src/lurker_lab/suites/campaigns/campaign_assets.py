"""Stage approved script siblings from the frozen worker archive."""

from zipfile import ZipFile

from lurker_lab.common.records import atomic_bytes, sha256_file


def stage_scripts(inputs, directory, group, scripts):
    if inputs.tools_archive is None or sha256_file(inputs.tools_archive) != inputs.tools_sha256:
        raise ValueError("Campaign requires the frozen suite archive")
    with ZipFile(inputs.tools_archive) as archive:
        for name in scripts:
            entry = archive.getinfo(f"lurker_lab/_assets/{group}/{name}")
            if not 0 < entry.file_size <= 256 * 1024:
                raise ValueError("Campaign script exceeds the asset size bound")
            atomic_bytes(directory / name, archive.read(entry))
    return directory / scripts[0]
