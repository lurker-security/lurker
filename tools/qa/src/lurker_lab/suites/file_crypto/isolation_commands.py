"""Fixed E11 invocations; requests cannot supply commands or credential bytes."""

from pathlib import PurePosixPath

from .isolation_spec import validate_isolation_spec


DEPENDENCY_DIAGNOSTICS = {
    'gnupg': 'GnuPG is unavailable. Install gpg and make it available on PATH.',
    'openssl': 'OpenSSL 3 or newer is required for CMS. Install OpenSSL or add its executable to PATH.',
}


def isolation_command(claim, name):
    if name not in ('backend-version', 'missing-backend', 'age-encrypt', 'age-decrypt'):
        raise ValueError('unknown isolated file command')
    specification = claim['specification']
    if specification.get('schema') != 3:
        raise ValueError('isolated file commands require the pinned public input profile')
    selection = validate_isolation_spec(specification, claim['lock']['uid'])
    environment = {'HOME': '/work/home', 'TMPDIR': '/work/tmp', 'PATH': specification['search_path'],
                   'LC_ALL': 'C', 'LANG': 'C', 'TZ': 'UTC'}
    # Every directory comes from the frozen, copied ELF inventory. The command
    # runs after permanent privilege removal, with no inherited loader settings.
    libraries = sorted({str(PurePosixPath(record['path']).parent) for record in specification['files']
                        if '.so' in PurePosixPath(record['path']).name})
    if libraries:
        environment['LD_LIBRARY_PATH'] = ':'.join(libraries)
    entry, payload = selection['entry'], '/work/payload/'
    prompts, diagnostics = [], {}
    if name == 'backend-version':
        backend = selection['present_backend']
        argv = [selection['present_candidates'][0], '--version' if backend == 'gnupg' else 'version']
        diagnostics = {'backend-version': 'gpg (GnuPG)' if backend == 'gnupg' else 'OpenSSL'}
    else:
        backend = selection['missing'] if name == 'missing-backend' else 'age'
        decrypt = name == 'age-decrypt'
        source = 'encrypted.age' if decrypt else 'input.pdf'
        destination = {'missing-backend': 'missing.out', 'age-encrypt': 'encrypted.age', 'age-decrypt': 'restored.pdf'}[name]
        argv = [entry, 'decrypt' if decrypt else 'encrypt', '--method', backend, '--passphrase',
                payload + source, payload + destination]
        prompts = [b'Passphrase: '] if decrypt else [b'New passphrase: ', b'Confirm new passphrase: ']
        if name == 'missing-backend':
            diagnostics = {'dependency': DEPENDENCY_DIAGNOSTICS[backend]}
    return {'name': name, 'argv': argv, 'environment': environment, 'prompts': prompts,
            'diagnostics': diagnostics, 'seconds': 30 if name == 'backend-version' else 60}
