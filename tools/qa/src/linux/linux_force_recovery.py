"""Release a completed L03 replacement after the rename observer failed."""

from lurker_lab.suites.interfaces.private_cleanup import cleanup_private_trees
from lurker_lab.suites.storage.storage_prompts import private_image_record


def replacement_source(claim, job, created, forced, publication):
    for action, flags, receipt in (('create', [], created), ('force-closed', ['--force'], forced)):
        argv = ['/usr/lib/lurker/bin/lurker', 'create', *flags, '--key-file',
                str(job / 'payload/keyfiles/original.bin'), claim['image'], '--size=512MiB']
        if (receipt['argv'] != argv or receipt['log'] != str(job / action / 'observed.log')
                or receipt['status'] != 'completed' or receipt['exit'] != 0 or receipt['prompts'] != 0
                or receipt['protocol_valid'] is not True or receipt['terminal_eof'] is not True
                or receipt['retained'] is not False):
            raise ValueError('Both assigned key file commands must have completed.')
    original, replacement = publication['original'], publication['replacement']
    if (not all(private_image_record(item, claim['lock']['uid']) and item['gid'] == claim['gid']
                for item in (original, replacement)) or original['device'] != replacement['device']
            or original['inode'] == replacement['inode'] or publication['only_image_remains'] is not True
            or publication['original_bytes_unchanged'] is not True or publication['rename_observed'] is not False):
        raise ValueError('The two private files do not match the failed publication.')
    return replacement


def retire_replacement(fixture, expected, observed, source):
    # Binding checks the file, profile, parent, kernel loops and process references.
    if observed == expected:
        observed = fixture('bind-source')
    bound = observed['claim']
    claim = expected['claim'] | dict(source=source, profile=bound['profile'])
    if bound != claim or not bound['profile']:
        raise ValueError('The private replacement file has changed.')

    def verify(record, status):
        release = record['state'].get('release') or {}
        if (record['claim'] != claim or release.get('kernel_loops') != 0 or release.get('process_references') != 0
                or record['state'] != expected['state'] | dict(status=status, release=release)):
            raise ValueError('The private replacement has active references or a changed journal.')

    if observed['state']['status'] != 'retired':
        verify(observed, 'closed')
        observed = fixture('retire')
    verify(observed, 'retired')
    return observed


def release_keyfiles(job):
    """Release just the two private test files left by a deferred cleanup."""
    import os
    from pathlib import Path
    import stat
    from types import SimpleNamespace

    root = Path(job)
    if root.resolve(strict=True) != root:
        return False
    payload = root / 'payload'
    if not os.path.lexists(payload):
        return True
    keys = payload / 'keyfiles'
    for path, names in ((payload, {'keyfiles'}), (keys, {'original.bin', 'clone.bin'})):
        info = path.lstat()
        if info.st_mode != stat.S_IFDIR | 0o700 or info.st_uid != os.getuid() or set(os.listdir(path)) != names:
            return False
    for key in keys.iterdir():
        info = key.lstat()
        if (info.st_mode != stat.S_IFREG | 0o600 or info.st_uid != os.getuid()
                or info.st_nlink != 1 or info.st_size != 32):
            return False
    return cleanup_private_trees(SimpleNamespace(work=root, retained=[]), names=('payload',))['clean']


def keyfile_cleanup_program():
    import inspect
    from lurker_lab.suites.interfaces.private_cleanup import observe_tree

    return '\n'.join(['import os, stat, shutil, sys, json', 'from pathlib import Path',
                      inspect.getsource(observe_tree), inspect.getsource(cleanup_private_trees),
                      inspect.getsource(release_keyfiles), "print(json.dumps(release_keyfiles(json.load(sys.stdin)['job'])))"])
