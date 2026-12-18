"""Stage approved script siblings from the frozen worker archive."""

import hashlib
import io
from zipfile import ZipFile

from lurker_lab.common.records import atomic_bytes, bounded_regular_file


def script_bytes(inputs, group, scripts):
    if inputs.tools_archive is None:
        raise ValueError("Campaign requires the frozen suite archive")
    data = bounded_regular_file(inputs.tools_archive, 64 * 1024**2)
    if hashlib.sha256(data).hexdigest() != inputs.tools_sha256:
        raise ValueError("Campaign requires the frozen suite archive")
    with ZipFile(io.BytesIO(data)) as archive:
        for name in scripts:
            entry = archive.getinfo(f"lurker_lab/_assets/{group}/{name}")
            if not 0 < entry.file_size <= 256 * 1024:
                raise ValueError("Campaign script exceeds the asset size bound")
            yield name, archive.read(entry)


def stage_scripts(inputs, directory, group, scripts):
    for name, data in script_bytes(inputs, group, scripts):
        atomic_bytes(directory / name, data)
    return directory / scripts[0]
