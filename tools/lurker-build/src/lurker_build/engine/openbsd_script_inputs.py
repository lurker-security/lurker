"""Prepare the native inputs for the four OpenBSD LKL source checks."""

import os
from pathlib import Path
import subprocess
import tarfile

from lurker_build.common.dependencies import inputs as release_inputs
from lurker_build.common.downloads import fetch_pinned
from lurker_build.common.records import sha256_file
from .script_test_tools import input_stage


def prepare(source_root, work_path, make, cc):
    work = Path(work_path)
    work.mkdir(mode=0o700)
    cache = work / 'downloads'
    lkl = release_inputs('linux-filesystem', source_root)['lkl']
    url = f"https://codeload.github.com/{lkl['repository']}/tar.gz/{lkl['revision']}"
    os.link(fetch_pinned(lkl | {'url': url}, cache), work / 'lkl.tar.gz')
    os.link(fetch_pinned(release_inputs('glibc-elf', source_root), cache), work / 'glibc-elf.h')

    # Retain upstream timestamps so the bc build uses its generated files.
    bc = release_inputs('openbsd-lkl', source_root)['bc']
    with tarfile.open(fetch_pinned(bc, cache), 'r:gz') as archive:
        archive.extractall(work, filter='data')
    source = work / ('bc-' + bc['version'])
    build = work / 'bc-build'
    build.mkdir(mode=0o700)
    subprocess.run(['/bin/sh', str(source / 'configure'), f'CC={cc}'], cwd=build, check=True)
    subprocess.run([make, '-j1'], cwd=build, check=True)


def openbsd_script_inputs(case, inputs, environment):
    root = case.work / 'openbsd-source-inputs'
    child = ('import sys; sys.path.insert(0, sys.argv.pop(1)); '
             'from lurker_build.engine.openbsd_script_inputs import prepare; prepare(*sys.argv[1:])')
    argv = [inputs.tools['python'], '-B', '-c', child, str(inputs.tools_archive), str(inputs.source),
            str(root), inputs.tools['make'], inputs.tools['cc']]
    input_stage(case, inputs, environment, 'openbsd-lkl-source-inputs', argv)
    paths = {'LURKER_OPENBSD_LKL_BC': root / 'bc-build/bc/bc',
             'LURKER_OPENBSD_LKL_ARCHIVE': root / 'lkl.tar.gz',
             'LURKER_OPENBSD_LKL_ELF_HEADER': root / 'glibc-elf.h'}
    try:
        observed = {name: {'path': str(path), 'sha256': sha256_file(path)} for name, path in paths.items()}
    except OSError as error:
        case.block('setup', {'capability': 'openbsd-lkl-source-inputs', 'problem': str(error)})
    case.add_evidence('openbsd-lkl-source-inputs', observed)
    return environment | {name: str(path) for name, path in paths.items()}
