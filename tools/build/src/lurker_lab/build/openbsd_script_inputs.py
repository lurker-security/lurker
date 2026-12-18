"""Prepare the native inputs for the four OpenBSD LKL source checks."""

import os
from pathlib import Path
import runpy
import stat
import subprocess
import tarfile
import time
from urllib.error import HTTPError

from lurker_lab.common.recipes import prerequisite_scripts
from lurker_lab.common.downloads import fetch_pinned
from lurker_lab.common.records import sha256_file
from .script_test_tools import input_stage


GNU_BC_NAME = 'bc-1.08.2'
GNU_BC = {'url': f'https://ftp.gnu.org/gnu/bc/{GNU_BC_NAME}.tar.gz', 'bytes': 457557,
          'sha256': 'ae470fec429775653e042015edc928d07c8c3b2fc59765172a330d3d87785f86'}


def fetch_source(record, cache):
    # Never retry an integrity error, change upstream or bypass a rate limit.
    # A long or unrecognized Retry-After leaves the prerequisite blocked.
    for delay in (30, 60, None):
        try:
            return fetch_pinned(record, cache)
        except HTTPError as error:
            error.close()
            if error.code != 429 or delay is None:
                raise
            value = (error.headers or {}).get('Retry-After', str(delay))
            if not value.isascii() or not value.isdecimal() or len(value) > 3 or int(value) > 90:
                raise
            time.sleep(max(delay, int(value)))


def source_input(record, cache, downloads):
    # A previously verified toolchain download can be shared by digest. Copy
    # it privately and verify the snapshot before passing it to native tests.
    if downloads:
        directory = Path(downloads)
        if directory.is_symlink():
            raise ValueError('unexpected link to source downloads')
        if directory.exists():
            info = directory.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                raise ValueError('expected private source downloads')
            candidate = directory / record['sha256']
            if candidate.is_symlink():
                raise ValueError('unexpected link to cached source')
            if candidate.exists():
                info = candidate.lstat()
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                        or info.st_size != record['bytes'] or info.st_mode & 0o022):
                    raise ValueError('unexpected cached source identity or size')
                cache.mkdir(mode=0o700, exist_ok=True)
                output = cache / record['sha256']
                with open(candidate, 'rb', opener=lambda path, flags: os.open(
                        path, flags | os.O_NOFOLLOW | os.O_NONBLOCK)) as original, output.open('xb') as stream:
                    if not os.path.samestat(info, os.fstat(original.fileno())):
                        raise ValueError('cached source changed before copy')
                    remaining = record['bytes']
                    while remaining:
                        block = original.read(min(1024 * 1024, remaining))
                        if not block:
                            raise ValueError('short cached source')
                        stream.write(block)
                        remaining -= len(block)
                    if original.read(1):
                        raise ValueError('oversized cached source')
                if output.stat().st_size != record['bytes'] or sha256_file(output) != record['sha256']:
                    raise ValueError('cached source digest mismatch')
                return output
    return fetch_source(record, cache)


def prepare(builder_path, work_path, make, cc, downloads=''):
    work = Path(work_path)
    work.mkdir(mode=0o700)
    cache = work / 'downloads'
    builder = runpy.run_path(builder_path)
    inputs = {'lkl.tar.gz': {'url': builder['SOURCE_URL'], 'sha256': builder['SOURCE_SHA256'], 'bytes': 250488013},
              'glibc-2.42-elf.h': {'url': builder['ELF_HEADER_URL'], 'sha256': builder['ELF_HEADER_SHA256'], 'bytes': 195524}}
    for name, record in inputs.items():
        os.link(source_input(record, cache, downloads), work / name)

    # Preserve the pinned release's generated files and their upstream times.
    with tarfile.open(source_input(GNU_BC, cache, downloads), 'r:gz') as archive:
        archive.extractall(work, filter='data')
    source = work / GNU_BC_NAME
    build = work / 'bc-build'
    build.mkdir(mode=0o700)
    subprocess.run(['/bin/sh', str(source / 'configure'), f'CC={cc}'], cwd=build, check=True)
    subprocess.run([make, '-j1'], cwd=build, check=True)


def openbsd_script_inputs(case, inputs, environment, downloads=None):
    root = case.work / 'openbsd-source-inputs'
    builder_path = prerequisite_scripts(inputs.source) / 'build-openbsd-lkl.py'
    child = ('import sys; sys.path.insert(0, sys.argv.pop(1)); '
             'from lurker_lab.build.openbsd_script_inputs import prepare; prepare(*sys.argv[1:])')
    argv = [inputs.tools['python'], '-B', '-c', child, str(inputs.tools_archive), str(builder_path),
            str(root), inputs.tools['make'], inputs.tools['cc'], str(downloads or '')]
    input_stage(case, inputs, environment, 'openbsd-lkl-source-inputs', argv)
    paths = {'LURKER_OPENBSD_LKL_BC': root / 'bc-build/bc/bc',
             'LURKER_OPENBSD_LKL_ARCHIVE': root / 'lkl.tar.gz',
             'LURKER_OPENBSD_LKL_ELF_HEADER': root / 'glibc-2.42-elf.h'}
    try:
        observed = {name: {'path': str(path), 'sha256': sha256_file(path)} for name, path in paths.items()}
    except OSError as error:
        case.block('setup', {'capability': 'openbsd-lkl-source-inputs', 'problem': str(error)})
    case.add_evidence('openbsd-lkl-source-inputs', observed)
    return environment | {name: str(path) for name, path in paths.items()}
