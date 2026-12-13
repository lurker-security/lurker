"""Build a native Mac candidate in private lab paths, with durable child records."""

import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys

from lurker_lab.common.jobs import process_identity
from lurker_lab.common.records import atomic_json, read_json, sha256_file
from lurker_lab.common.source import private_directory
from lurker_lab.environment.report_runtime import inputs as runtime_inputs
from .macos_dmg_probe import inventory as runtime_inventory
from lurker_lab.common.commands import BUILD_ENVIRONMENT
from lurker_lab.common.macos_inputs import ASSETS, snapshot_inputs
from .schema import digest, fields, integer


SCRIPT = "import os,runpy,sys;site,jobs,script=sys.argv[1:4];sys.argv=sys.argv[3:];sys.path[:0]=[os.path.dirname(script),site];os.umask(0o022);os.environ['CARGO_BUILD_JOBS']=jobs;runpy.run_path(script,run_name='__main__')"


def validate_request(request):
    fields(request, 'source product target cache tools environment jobs architecture assets runtime')
    fields(request['product'], 'commit tree')
    digest(request['product']['commit'], git=True)
    digest(request['product']['tree'], git=True)
    integer(request['jobs'], 1)
    if request['jobs'] > 256 or request['architecture'] not in {'arm64', 'x86_64'} or set(request['assets']) != set(ASSETS):
        raise ValueError('native Mac build has invalid capacity, architecture or frozen assets')
    for name in ('source', 'target', 'cache'):
        path = Path(request[name])
        if not path.is_absolute() or path.is_symlink() or path != path.resolve():
            raise ValueError('native Mac build paths must be complete real paths')
    source, target, cache = (Path(request[name]) for name in ('source', 'target', 'cache'))
    if (source == target or source == cache or target.is_relative_to(source) or cache.is_relative_to(source)
            or target == cache or target.is_relative_to(cache) or cache.is_relative_to(target)):
        raise ValueError('native Mac build source, target and cache must be separate')
    tools = request['tools']
    for name in ('git', 'python', 'cargo', 'rustc', 'maven'):
        if not isinstance(tools.get(name), str) or not Path(tools[name]).is_absolute():
            raise ValueError('native Mac build lacks a selected tool path')
    environment = request['environment']
    if (not isinstance(environment, dict) or set(environment) - BUILD_ENVIRONMENT
            or any(not isinstance(value, str) or '\x00' in value for value in environment.values())
            or environment.get('CARGO_TARGET_DIR') != str(target)
            or not Path(environment.get('JAVA_HOME', '')).is_absolute()):
        raise ValueError('native Mac build environment differs from the approved SDK contract')
    runtime = request['runtime']
    if (runtime['python'] != tools['python'] or runtime['context']['python']['sha256'] != sha256_file(Path(tools['python']).resolve())
            or runtime['context']['inputs'] != runtime_inputs('macos-dmg') or runtime_inventory(runtime['site']) != runtime['files']):
        raise ValueError('native Mac packaging SDK changed after preflight')
    for name, sha in request['assets'].items():
        if sha256_file(source / name) != digest(sha):
            raise ValueError('native Mac packaging asset differs from the frozen source')
    return request


def build_commands(request, references):
    source, target, cache = (Path(request[name]) for name in ('source', 'target', 'cache'))
    tools, jobs, architecture = request['tools'], str(request['jobs']), request['architecture']
    triple = {'arm64': 'aarch64-apple-darwin', 'x86_64': 'x86_64-apple-darwin'}[architecture]

    def script(name, arguments):
        return [tools['python'], '-I', '-B', '-c', SCRIPT, request['runtime']['site'], jobs, str(source / 'scripts' / name), *arguments]

    return [
        ('veracrypt', script('build-macos-backends.py', ['--cache-dir', str(cache / 'veracrypt'), '--output-dir', str(target / 'release/macos-backends'), '--jobs', jobs, '--fuse-runtime', 'macfuse'])),
        ('folders', script('build-folder-backends.py', ['gocryptfs', 'cryfs', '--cache', str(cache / 'folders'), '--output', str(target / 'release/backends'), '--jobs', jobs])),
        ('cryptomator', script('build-cryptomator.py', ['--java-home', request['environment']['JAVA_HOME'], '--maven', tools['maven'], '--output', str(target / 'release/backends/cryptomator')])),
        ('products', [tools['cargo'], 'build', '--release', '--locked', '--target', triple, '--jobs', jobs, '-p', 'lurker-desktop', '-p', 'lurker-helper', '-p', 'lurker-cli']),
        ('launcher', ['/usr/bin/xcrun', 'clang', '-arch', architecture, '-mmacosx-version-min=12.0', '-Os', '-Wall', '-Wextra', '-Werror', str(source / 'native/macos/cryptomator-launcher.c'), '-o', str(Path(references) / 'lurker-cryptomator')]),
        ('dmg', script('build-macos-dmg.py', ['--folder-backends', 'gocryptfs', 'cryfs', 'cryptomator'])),
    ]


def copy_reference(source, destination):
    """Cargo may hard-link build outputs; copy their stable bytes before audit."""
    with os.fdopen(os.open(source, os.O_RDONLY | os.O_NOFOLLOW), 'rb') as incoming:
        before = os.fstat(incoming.fileno())
        if not stat.S_ISREG(before.st_mode) or not 32 <= before.st_size <= 1024**3:
            raise ValueError('native product build output is not a bounded regular file')
        with Path(destination).open('xb') as outgoing:
            shutil.copyfileobj(incoming, outgoing, 1024 * 1024)
            outgoing.flush()
            os.fsync(outgoing.fileno())
        after = os.fstat(incoming.fileno())
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
                after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise ValueError('native product changed while recording its pre-package input')
    Path(destination).chmod(0o755)


def native_command(journal, label, argv, source, environment, *, capture=False):
    """Wait for this exact child; the enclosing qualification job owns its limit."""
    root = Path(journal) / label
    root.mkdir(mode=0o700)
    atomic_json(root / 'intent.json', {'schema': 1, 'argv': argv, 'cwd': str(source), 'environment': environment})
    with ExitStack() as handles:
        log = handles.enter_context((root / 'native.log').open('xb'))
        errors = handles.enter_context((root / 'stderr.log').open('xb')) if capture else subprocess.STDOUT
        child = subprocess.Popen(argv, cwd=source, env=environment, stdin=subprocess.DEVNULL, stdout=log, stderr=errors, close_fds=True)
        try:
            atomic_json(root / 'process.json', {'pid': child.pid, 'signature': process_identity(child.pid)})
        finally:
            # Do not orphan or kill a child if recording its identity fails.
            exit_value = child.wait()
    output = root / 'native.log'
    result = {'schema': 1, 'exit': exit_value, 'log_sha256': sha256_file(output), 'log_bytes': output.stat().st_size}
    if capture:
        result.update(stderr_sha256=sha256_file(root / 'stderr.log'), stderr_bytes=(root / 'stderr.log').stat().st_size)
    atomic_json(root / 'result.json', result)
    if exit_value:
        raise subprocess.CalledProcessError(exit_value, argv)
    if capture:
        if output.stat().st_size > 16 * 1024**2:
            raise ValueError('native metadata output exceeds its capture limit')
        return output.read_bytes()
    return None


def build(request, journal):
    if os.geteuid() == 0 or sys.platform != 'darwin' or os.uname().machine != request['architecture']:
        raise ValueError('Mac candidate builds require the native nonroot Mac account')
    validate_request(request)
    journal = Path(journal)
    private_directory(journal.parent)
    journal.mkdir(mode=0o700)
    atomic_json(journal / 'request.json', request)
    source, target, cache = (Path(request[name]) for name in ('source', 'target', 'cache'))
    private_directory(target)
    private_directory(cache)
    references = journal / 'references'
    references.mkdir(mode=0o700)
    environment = request['environment'] | {'LC_ALL': 'C', 'LANG': 'C', 'TZ': 'UTC', 'PYTHONDONTWRITEBYTECODE': '1'}

    def run(label, argv, *, capture=False):
        return native_command(journal, label, argv, source, environment, capture=capture)

    git = request['tools']['git']
    for label, args, expected in [('commit', ['rev-parse', 'HEAD'], request['product']['commit']),
                                  ('tree', ['rev-parse', 'HEAD^{tree}'], request['product']['tree']),
                                  ('clean', ['status', '--porcelain', '--untracked-files=all'], '')]:
        if run('source-' + label, [git, '--no-optional-locks', *args], capture=True).decode().strip() != expected:
            raise ValueError('Mac source checkout differs from its selected product identity')
    commands = build_commands(request, references)
    for label, argv in commands[:-1]:
        run(label, argv)
    triple = {'arm64': 'aarch64-apple-darwin', 'x86_64': 'x86_64-apple-darwin'}[request['architecture']]
    for name in ('lurker', 'lurker-helper', 'lurker-desktop'):
        copy_reference(target / triple / 'release' / name, references / name)
    observed = snapshot_inputs(source, target, references, request['architecture'], request['product']['commit'], request['assets'])
    atomic_json(journal / 'inputs.json', observed)
    inputs_sha = sha256_file(journal / 'inputs.json')
    run(*commands[-1])
    if sha256_file(journal / 'inputs.json') != inputs_sha:
        raise ValueError('pre-package input manifest changed while making the DMG')
    # The app audit will compare this candidate with inputs.json after a
    # read-only attachment. A successful build alone grants no B04 credit.
    candidates = list((source / 'dist').glob('Lurker-*-macos-' + request['architecture'] + '.dmg'))
    if len(candidates) != 1:
        raise ValueError('Mac build did not publish one unambiguous native DMG')
    candidate = candidates[0]
    info = candidate.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not 0 < info.st_size <= 8 * 1024**3:
        raise ValueError('Mac candidate is linked, special, empty or oversized')
    sha = sha256_file(candidate)
    checksum = candidate.with_suffix('.dmg.sha256')
    if checksum.is_symlink() or checksum.stat().st_size > 4096 or checksum.read_text() != sha + '  ' + candidate.name + '\n':
        raise ValueError('Mac candidate checksum differs from the built distribution artifact')
    result = {'schema': 1, 'built': True, 'candidate': str(candidate), 'sha256': sha, 'bytes': info.st_size,
              'inputs': str(journal / 'inputs.json'), 'inputs_sha256': inputs_sha, 'source_commit': request['product']['commit']}
    atomic_json(journal / 'result.json', result)
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--request', type=Path, required=True)
    parser.add_argument('--sha256', required=True)
    parser.add_argument('--journal', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(argv)
    if args.output.exists() or args.output.is_symlink():
        parser.error('Mac pipeline output must be a new file')
    try:
        if args.request.stat().st_size > 16 * 1024**2 or sha256_file(args.request) != digest(args.sha256):
            raise ValueError('Mac pipeline request differs from its recorded digest')
        result = build(read_json(args.request), args.journal)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        result = {'schema': 1, 'built': False, 'error': str(error)}
    atomic_json(args.output, result)
    return 0 if result['built'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
