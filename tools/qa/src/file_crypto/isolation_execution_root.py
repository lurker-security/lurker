"""Verify immutable runtime and bounded private work without publishing its bytes."""

import hashlib
import json
import stat

from .file_discovery import absent_candidates
from .isolation_devfs import inspect_file_devfs
from .isolation_root import root_path, root_record, root_tree


def inspect_execution_root(journal, claim):
    """Return private observations only to the original, locked case supervisor."""
    if (claim['specification'].get('schema') != 3 or (journal/'retire.intent.json').exists()
            or (journal/'retired.json').exists() or (journal/'runs/startup').exists()):
        raise ValueError('isolated file execution requires its original live public-input transaction')
    prepared = root_record(journal/'prepared.json')
    root = root_path(journal/'root', True)
    if (prepared['transaction'] != claim['transaction'] or prepared['lock'] != claim['lock']
            or prepared['root'] != str(root)
            or prepared['specification_sha256'] != hashlib.sha256(json.dumps(claim['specification'], sort_keys=True).encode()).hexdigest()):
        raise ValueError('isolated file execution changed its original preparation identity')
    if prepared.get('devfs') is not None:
        inspect_file_devfs(journal, root, prepared['devfs'])
    current = root_tree(root, prepared.get('devices', []), prepared.get('devfs'))
    original = {record['path']: record for record in prepared['tree']}
    observed = {record['path']: record for record in current}
    work = {'/work', '/work/home', '/work/tmp', '/work/payload'}
    public = '/work/payload/input.pdf'
    if public not in original or any(name not in original for name in work):
        raise ValueError('isolated file execution lacks its sealed work directories or public input')
    immutable = {name: record for name, record in original.items() if not (name == '/work' or name.startswith('/work/'))}
    if immutable != {name: record for name, record in observed.items() if not (name == '/work' or name.startswith('/work/'))}:
        raise ValueError('isolated file execution changed an immutable runtime entry')
    if observed.get(public) != original[public]:
        raise ValueError('isolated file execution changed its sealed public input')
    for name in work:
        before, after = original[name], observed.get(name, {})
        if {key: value for key, value in before.items() if key != 'links'} != {key: value for key, value in after.items() if key != 'links'}:
            raise ValueError('isolated file execution changed a sealed work directory identity')
    private = [record for record in current if record['path'].startswith('/work/') and record['path'] not in work | {public}]
    if len(private) > 128 or sum(record.get('bytes', 0) for record in private) > 8*1024*1024:
        raise ValueError('isolated private work exceeds its entry or byte bound')
    uid, gid = original['/work']['uid'], original['/work']['gid']
    if uid != claim['lock']['uid'] or uid <= 0:
        raise ValueError('isolated private work changed its login owner')
    for record in private:
        path, mode = record['path'], record['mode']
        payload = path.startswith('/work/payload/')
        leaf = path[len('/work/payload/'):] if payload else ''
        allowed = (leaf in {'encrypted.age', 'restored.pdf', 'missing.out'}
                   or leaf.startswith('.lurker-file-') and '/' not in leaf and 1 <= len(leaf) <= 128) if payload else (
                       path.startswith('/work/home/') or path.startswith('/work/tmp/'))
        directory = stat.S_ISDIR(mode)
        if (not allowed or path.count('/') > 10 or record['uid'] != uid or record['gid'] != gid
                or stat.S_IMODE(mode) != (0o700 if directory else 0o600)
                or (payload and directory) or (not directory and (not stat.S_ISREG(mode) or record['links'] != 1))):
            raise ValueError('isolated private work contains an unexpected path, type, mode or owner')
    missing = absent_candidates(root, claim['specification']['missing'], claim['specification']['search_path'])
    if not missing['absent']:
        raise ValueError('isolated file execution no longer excludes its missing dependency')
    return prepared, current
