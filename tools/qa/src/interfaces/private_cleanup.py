"""Observe and remove owned private file trees, preserving unresolved services."""

from contextlib import contextmanager
import os
from pathlib import Path
import shutil
import stat


TREES = ('payload', 'home', 'tmp', 'reboot-home', 'reboot-tmp', 'storage-inputs')


def private_cleanup_source():
    """Use the same directory limits and checks in the login recovery programs."""
    from inspect import getsource

    return '\n'.join(('import os, shutil, stat', 'from pathlib import Path', f'TREES = {TREES!r}',
                       getsource(observe_tree), getsource(cleanup_private_trees)))


def grant_directories(case, *names):
    """Use the executor for installed cases. Local controls use their own work root."""
    paths = [case.work / name for name in names]
    if hasattr(type(case), 'request'):
        case.request('directories', names)
    elif 'resources' in vars(case):
        case.resources.grant(names)
    else:
        for path in paths:
            path.mkdir(mode=0o700)
    return paths


@contextmanager
def private_payload(case, *, label='private-file-cleanup'):
    if hasattr(type(case), 'request'):
        case.request('private-files', label)
        yield case.work / 'payload'
        return
    [payload] = grant_directories(case, 'payload')
    case.cleanup = 'unknown'
    try:
        yield payload
    finally:
        result = cleanup_private_trees(case)
        record_release(case, label, result)
    case.check('cleanup-complete', result['clean'])


def record_release(case, label, result):
    case.add_evidence(label, result)
    case.cleanup = 'clean'
    if not result['clean']:
        uncertain = case.retained or result.get('problem') == 'private-tree-ownership-unresolved'
        case.cleanup = 'unknown' if uncertain else 'retained'
        if not case.retained:
            case.retained.append({'kind': 'private-fixture', 'path': str(case.work), 'reason': 'ownership'})


def observe_tree(path):
    result = {'exists': True, 'private': False, 'files': 0, 'directories': 0, 'links': 0, 'sockets': 0, 'errors': 0}
    descriptor = None
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK)
        info = os.fstat(descriptor)
        result.update(device=info.st_dev, inode=info.st_ino,
                      private=info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700)
        if not result['private']:
            return result

        def error(_):
            result['errors'] += 1

        for relative, directories, files, current in os.fwalk('.', dir_fd=descriptor, follow_symlinks=False, onerror=error):
            if relative.count(os.sep) > 32 or result['files'] + result['directories'] + len(files) + len(directories) > 10000:
                result['errors'] += 1
                break
            result['directories'] += 1
            for name in directories + files:
                entry = os.stat(name, dir_fd=current, follow_symlinks=False)
                if entry.st_dev != info.st_dev:
                    result['errors'] += 1
                    return result
                mode = entry.st_mode
                result['links'] += stat.S_ISLNK(mode)
                result['sockets'] += stat.S_ISSOCK(mode)
                result['files'] += not stat.S_ISDIR(mode)
    except FileNotFoundError:
        if descriptor is None:
            result.update(exists=False, private=True)
        else:
            result['errors'] += 1
    except OSError:
        result['errors'] += 1
    finally:
        if descriptor is not None:
            os.close(descriptor)
    return result


def cleanup_private_trees(case, names=('payload', 'home', 'tmp'), *, expected=None):
    """Only direct, predefined children of the case work directory are eligible."""
    if not names or len(set(names)) != len(names) or set(names) - set(TREES):
        raise ValueError('private cleanup requires predefined case directories')
    if expected is None and 'resources' in vars(case):
        return case.resources.release_trees(names)
    if case.retained:
        return {'clean': False, 'problem': 'retained-process-ownership', 'trees': {}}
    paths = {name: Path(case.work) / name for name in names}
    if expected is not None:
        for name, path in paths.items():
            try:
                info = path.lstat()
            except FileNotFoundError:
                continue
            if (expected.get(name) != {'device': info.st_dev, 'inode': info.st_ino, 'uid': info.st_uid}
                    or not stat.S_ISDIR(info.st_mode)):
                return {'clean': False, 'problem': 'private-tree-identity-changed', 'trees': {}}
    observations = {name: observe_tree(path) for name, path in paths.items()}
    ready = (shutil.rmtree.avoids_symlink_attacks and all(item['private'] and not item['errors'] and not item['sockets']
                                                       for item in observations.values()))
    if not ready:
        return {'clean': False, 'problem': 'private-tree-ownership-unresolved', 'trees': observations}
    # Check every root before removing any tree. Never record private entry names.
    for name, path in paths.items():
        if observations[name]['exists']:
            try:
                info = path.lstat()
                if (info.st_dev, info.st_ino) != (observations[name]['device'], observations[name]['inode']):
                    return {'clean': False, 'problem': 'private-tree-identity-changed', 'trees': observations}
            except OSError:
                return {'clean': False, 'problem': 'private-tree-identity-unavailable', 'trees': observations}
    removed, errors = 0, 0
    for name, path in paths.items():
        if observations[name]['exists']:
            try:
                shutil.rmtree(path)
                removed += 1
            except OSError:
                errors += 1
    return {'clean': errors == 0 and not any(os.path.lexists(path) for path in paths.values()),
            'removed_trees': removed, 'errors': errors, 'trees': observations}
