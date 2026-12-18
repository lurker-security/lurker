"""Complete a compact Linux tcryptDump using both original VeraCrypt headers."""

from pathlib import Path

from lurker_lab.common.recipes.pkg_inputs import administrator_file
from lurker_lab.suites.dragonfly.dragonfly_veracrypt_header import (
    ITERATIONS, keyfile_header_credential, native_header_profiles,
)
from lurker_lab.suites.file_crypto.file_objects import identity
from lurker_lab.suites.storage.storage_source_digest import read_veracrypt_header_regions
from lurker_lab.suites.storage.tcrypt_header import expected_tcrypt_header
from .linux_guard import root_path
from .linux_loop_identity import storage_source_record


class MissingHeaderObserver(Exception):
    """The short native dump requires a separate trusted header observer."""


def header_library():
    for directory in ('/usr/lib/x86_64-linux-gnu', '/usr/lib64', '/usr/lib'):
        link = Path(directory) / 'libgcrypt.so.20'
        try:
            path = root_path(link.resolve(strict=True))
            if path.parent != link.parent or not path.name.startswith('libgcrypt.so.20.'):
                raise ValueError('Unexpected libgcrypt path')
            return link, administrator_file(link)
        except FileNotFoundError:
            continue
        except (OSError, ValueError) as error:
            raise MissingHeaderObserver from error
    raise MissingHeaderObserver


def verified_tcrypt_header(case, result, cipher, path, original, *, secret=None, key=None):
    """Require authenticated native output. Never infer omitted fields from file size."""
    header = result['tcrypt_header']
    compact = result.get('tcrypt_compact_cipher')
    if compact is None:
        return header
    if (header is not None or compact != cipher or result['status'] != 'completed'
            or not result['protocol_valid'] or result['exit'] != 0 or result['retained']
            or result['prompts'] != 1 or result['terminal_eof'] is not True
            or (key is None) == (secret is None)):
        return None
    source = Path(path)
    link, library = header_library()
    try:
        info = source.lstat()
        if storage_source_record(info) != original:
            return None
        regions = read_veracrypt_header_regions(source, identity(info))
        credential = secret if key is None else keyfile_header_credential(key[1])
        proof = native_header_profiles(regions, cipher, credential, library, library_link=link)
        if identity(source.lstat()) != identity(info):
            return None
    except (OSError, ValueError, AttributeError):
        return None
    expected = expected_tcrypt_header(cipher)
    full = expected | {'iterations': ITERATIONS}
    if proof['profiles'] != {'primary': full, 'backup': full} or proof['library_sha256'] != library[1]:
        return None
    case.add_evidence('compact-dump-header-proof', proof)
    return {name: proof['profiles']['primary'][name] for name in expected}
