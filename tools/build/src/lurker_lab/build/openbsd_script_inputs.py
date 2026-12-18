"""Prepare the native inputs for the four OpenBSD LKL source checks."""

import os
from pathlib import Path
import runpy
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


def prepare(builder_path, work_path, make, cc):
    work = Path(work_path)
    work.mkdir(mode=0o700)
    cache = work / 'downloads'
    builder = runpy.run_path(builder_path)
    inputs = {'lkl.tar.gz': {'url': builder['SOURCE_URL'], 'sha256': builder['SOURCE_SHA256'], 'bytes': 250488013},
              'glibc-2.42-elf.h': {'url': builder['ELF_HEADER_URL'], 'sha256': builder['ELF_HEADER_SHA256'], 'bytes': 195524}}
    for name, record in inputs.items():
        os.link(fetch_source(record, cache), work / name)

    # Preserve the pinned release's generated files and their upstream times.
    with tarfile.open(fetch_source(GNU_BC, cache), 'r:gz') as archive:
        archive.extractall(work, filter='data')
    source = work / GNU_BC_NAME
    build = work / 'bc-build'
    build.mkdir(mode=0o700)
    subprocess.run(['/bin/sh', str(source / 'configure'), f'CC={cc}'], cwd=build, check=True)
    subprocess.run([make, '-j1'], cwd=build, check=True)


def openbsd_script_inputs(case, inputs, environment):
    root = case.work / 'openbsd-source-inputs'
    builder_path = prerequisite_scripts(inputs.source) / 'build-openbsd-lkl.py'
    child = ('import sys; sys.path.insert(0, sys.argv.pop(1)); '
             'from lurker_lab.build.openbsd_script_inputs import prepare; prepare(*sys.argv[1:])')
    argv = [inputs.tools['python'], '-B', '-c', child, str(inputs.tools_archive), str(builder_path),
            str(root), inputs.tools['make'], inputs.tools['cc']]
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
