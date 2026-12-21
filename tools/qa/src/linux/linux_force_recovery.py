"""Release a completed L03 replacement after the rename observer failed."""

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
