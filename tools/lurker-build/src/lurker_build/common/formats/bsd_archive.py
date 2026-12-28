"""Shared complete-stream and internal-link checks for native BSD tar packages."""

from pathlib import PurePosixPath
import tarfile

from lurker_build.common.formats.unix_stage import resolve_link


def complete_tar_stream(source, encoded_end):
    # Consume every compressed member after the final admitted tar entry.
    # Native OpenBSD can concatenate gzip members within one valid tar stream.
    source.fileobj.seek(encoded_end)
    padding = 0
    for block in iter(lambda: source.fileobj.read(1024**2), b''):
        padding += len(block)
        if any(block) or padding > 1024**2:
            raise ValueError('BSD archive has nonzero or excessive trailing data')
    if padding < 1024:
        raise ValueError('BSD archive omits its complete tar end records')


def payload_links(members, prefix):
    if prefix not in {'usr/local/', 'usr/pkg/'}:
        raise ValueError('BSD archive requires an admitted native payload prefix')
    complete, directories = dict(members), set()
    for name in members:
        if not name.startswith(prefix):
            raise ValueError('BSD archive member leaves its native prefix')
        for parent in PurePosixPath(name).parents:
            if str(parent) == '.':
                continue
            if str(parent) in members:
                raise ValueError('BSD payload has a nondirectory ancestor')
            directory = tarfile.TarInfo(str(parent))
            directory.type = tarfile.DIRTYPE
            complete[str(parent)] = directory
            if str(parent).startswith(prefix):
                directories.add(str(parent))
    for name, member in members.items():
        if member.issym() and not resolve_link(name, complete).startswith(prefix):
            raise ValueError('BSD payload link leaves its native prefix')
    return sorted(directories)
