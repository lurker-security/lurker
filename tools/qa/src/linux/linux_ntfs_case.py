"""Freeze the Linux V01 NTFS procedure and admit its native NTFS tools."""

from pathlib import Path
import shutil

from lurker_lab.suites.planning.catalog import LINUX, assertion
from .linux_guard import root_path
from .linux_ntfs_identity import NTFS_MOUNTS
from lurker_lab.suites.storage.storage_recipe import storage_smoke_recipe


def linux_ntfs_recipe(host, *, backend='luks'):
    if host not in LINUX or backend not in {'luks', 'luks1', 'veracrypt'}:
        raise ValueError('The native NTFS lifecycle requires an assigned Linux case')
    recipe = storage_smoke_recipe(host, 'S03')
    recipe.update(key=f'{host}/V01/{backend}/ntfs/inner/file/mixed/cli/passphrase/aes/default',
                  id='V01', suite='storage')
    parameters = recipe['parameters']
    parameters.update(create_selection='explicit-native-cli', filesystem_option='ntfs')
    parameters['profile'].update(backend=backend, filesystem='ntfs', native_filesystem='ntfs')
    if backend != 'luks':
        parameters['create_profile'] = {'backend': backend, 'cipher': 'aes'}
    checks = []
    for item in recipe['assertions']:
        name = item['id']
        checks.append(item)
        if name == 'installed-artifact-match':
            checks.append(assertion('native-ntfs-ready'))
        elif name in {'namespace-source-chain-stable', 'payload-append-source-chain-stable', 'payload-verify-source-chain-stable'}:
            phase = 'write' if name.startswith('namespace') else name.split('-')[1]
            checks.extend((assertion(phase + '-ntfs-owner-access'), assertion(phase + '-ntfs-unrelated-access-denied')))
            if phase == 'verify':
                checks.append(assertion('ntfs-feature-observations-recorded'))
    recipe['assertions'] = checks
    return recipe


def require_native_ntfs(case, identity, environment):
    def tool(name):
        discovered = shutil.which(name, path=environment['PATH'])
        if discovered is not None:
            root_path(Path(discovered).parent.resolve(strict=True), directory=True)
            root_path(Path(discovered).resolve(strict=True))
        return discovered

    try:
        formatter, modinfo = tool('mkntfs'), tool('modinfo')
    except (OSError, ValueError) as error:
        case.block('setup', {'capability': 'native-ntfs-tools', 'problem': str(error)})
    if not formatter:
        case.block('setup', {'capability': 'tool.mkntfs', 'problem': 'native-ntfs-formatter-unavailable'})
    filesystems = Path('/proc/filesystems').read_text(encoding='ascii').split()
    driver = 'ntfs3' if 'ntfs3' in filesystems else None
    if driver is None and modinfo is not None:
        for name in ('ntfs3', 'ntfs'):
            observed = case.operation(name + '-module-description', [modinfo, '-k', identity.release, '-F', 'description', name],
                                      case.work, environment, timeout_seconds=30)
            if case.retained or observed['status'] != 'completed':
                case.check('native-ntfs-ready', False, failure_reason='timeout')
            with Path(observed['log']).open('rb') as stream:
                description = stream.read(4097)
            if (observed['exit'] == 0 and len(description) <= 4096
                    and (name == 'ntfs3' or any(line.strip() == b'NTFS read-write filesystem driver'
                                                for line in description.splitlines()))):
                driver = name
                break
    evidence = {'formatter': formatter, 'release': identity.release}
    if driver is None and case.recipe['operation'] in {'cli-storage', 'linux-directory-lifecycle'}:
        # Lurker uses mount -t ntfs-3g only when neither kernel writer is available.
        try:
            for name in ('ntfs-3g', 'mount.ntfs-3g'):
                path = tool(name)
                if path is None:
                    case.block('setup', {'capability': 'tool.' + name, 'problem': 'native-ntfs-helper-unavailable'})
                evidence[name] = path
        except (OSError, ValueError) as error:
            case.block('setup', {'capability': 'native-ntfs-tools', 'problem': str(error)})
        driver = 'ntfs-3g'
    if driver is None:
        case.block('setup', {'capability': 'native-ntfs-kernel-driver', 'problem': 'writable-native-ntfs-unavailable'})
    case.add_evidence('native-ntfs', evidence | {'driver': driver, 'mount_type': NTFS_MOUNTS[driver]})
    case.check('native-ntfs-ready', True)
    return driver
