"""Run the DragonFly Y08 FAT32 exchange case with the installed CLI."""

from lurker_lab.suites.storage.storage_commands import cli_size
import hashlib
import inspect
import os
from pathlib import Path
import secrets

from lurker_lab.common.records import json_bytes, reject_constant, unique_object
from lurker_lab.suites.bsd.bsd_reader_admin import bounded_regular_file
from lurker_lab.suites.bsd.bsd_veracrypt_keyfile import admit_bsd_veracrypt_case
from lurker_lab.suites.bsd.bsd_veracrypt_refusal import BSDVeraCryptRefusal
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.planning.catalog import assertion, key_for
from lurker_lab.suites.packages.pkg_guard import boot_fields, boot_matches, guard_owner, root_path
from lurker_lab.suites.packages.pkg_program import administrator_python
from lurker_lab.suites.storage.storage_source_digest import VERACRYPT_FILE_BYTES


OPERATION = 'dragonfly-fat32-exchange'
ASSET = 'lurker_lab/_assets/dragonfly-platform/test-backends.py'
IMAGE_BYTES = 260 * 1024**2


def dragonfly_fat32_recipe():
    host = 'dragonflybsd'
    assertions = [assertion(name) for name in ('installed-artifact-match', 'native-inventory-readable',
                   'session-baseline-readable', 'create-terminal-protocol')]
    assertions += [assertion('create-exit', 0), assertion('created-source-owned'), assertion('create-left-no-attachment')]
    for phase in ('write', 'reopen'):
        assertions += [assertion(phase + '-terminal-protocol'), assertion(phase + '-exit', 0),
                       assertion(phase + '-native-fat32-match'), assertion(phase + '-payload-match'),
                       assertion(phase + '-close-exit', 0), assertion(phase + '-released')]
    assertions += [assertion('original-source-unchanged'), assertion('cleanup-complete')]
    return {'schema': 1, 'key': f'{host}/Y08/veracrypt/fat32/inner/file/mixed/cli/passphrase/aes/exchange',
            'id': 'Y08', 'host': host, 'suite': 'platform', 'operation': OPERATION, 'artifact_kind': 'installed',
            'timeout_seconds': 1800, 'requires': [key_for(host, 'B05')], 'fixture': 'private-files', 'privilege': 'mixed',
            'phase': 'exercise', 'cleanup': 'release-owned-storage',
            'parameters': {'size_gb': '0.25390625', 'minimum_cluster_bytes': 4096}, 'assertions': assertions}


def observe_fat32(request, *, case_id='Y08'):
    import hashlib
    import io
    import os
    import re
    import stat
    import zipfile
    from pathlib import Path

    if (case_id not in {'Y08', 'V01'} or not isinstance(request, dict)
            or set(request) != {'owner', 'archive', 'archive_sha256', 'source', 'point'}):
        raise ValueError('FAT32 observation requires its original case inputs')
    owner = guard_owner(request['owner'])
    image, point = Path(request['source']), Path(request['point'])
    if (owner['host_id'] != 'dragonflybsd' or not image.is_absolute() or image.name != 'image'
            or image.parent.name != 'payload' or image.resolve(strict=True) != image
            or re.fullmatch(rf'/tmp/lurker/lurker-{case_id.lower()}-[a-z0-9_]{{8}}/mnt', str(point)) is None):
        raise ValueError('FAT32 observation requires its original fixture paths')
    expected = image.lstat()
    image_bytes = VERACRYPT_FILE_BYTES if case_id == 'V01' else IMAGE_BYTES
    if (not stat.S_ISREG(expected.st_mode) or stat.S_IMODE(expected.st_mode) != 0o600
            or expected.st_nlink != 1 or expected.st_uid != owner['uid'] or expected.st_size != image_bytes):
        raise ValueError('FAT32 observation requires its original private exchange image')
    archive = bounded_regular_file(request['archive'], 16 * 1024**2)
    if hashlib.sha256(archive).hexdigest() != request['archive_sha256']:
        raise ValueError('FAT32 observation tools differ from the frozen suite')
    with zipfile.ZipFile(io.BytesIO(archive)) as content:
        item = content.getinfo(ASSET)
        if not 0 < item.file_size <= 256 * 1024:
            raise ValueError('FAT32 native observer exceeds its size limit')
        program = content.read(item)
    namespace = {'__name__': 'native_fat32_observer'}
    exec(compile(program, ASSET, 'exec'), namespace)
    geometry = namespace['owned_dragonfly_fat32_mapper'](image, point, include_serial=case_id == 'V01')
    mounted, current = point.stat(), image.lstat()
    image_fields = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_uid', 'st_gid', 'st_size')
    if ((mounted.st_uid, mounted.st_gid, stat.S_IMODE(mounted.st_mode)) != (owner['uid'], expected.st_gid, 0o700)
            or any(getattr(current, field) != getattr(expected, field) for field in image_fields)):
        raise ValueError('FAT32 mount root or exchange image ownership changed')
    guard_owner(owner)
    return geometry | {'uid': mounted.st_uid, 'gid': mounted.st_gid, 'image_bytes': expected.st_size}


def administrator_fat32_source(case_id='Y08'):
    if case_id not in {'V01', 'Y08'}:
        raise ValueError('FAT32 observer requires an assigned DragonFly case')
    functions = (unique_object, reject_constant, load_json, root_path, boot_fields, boot_matches, guard_owner,
                 bounded_regular_file, observe_fat32)
    source = (f'import json,os,stat,sys\nASSET={ASSET!r}\nIMAGE_BYTES={IMAGE_BYTES!r}\n'
              f'VERACRYPT_FILE_BYTES={VERACRYPT_FILE_BYTES!r}\nCASE_ID={case_id!r}\n')
    source += '\n'.join(inspect.getsource(function) for function in functions)
    return source + '''
try:
 raw=sys.stdin.buffer.read(16385)
 if len(raw)>16384:raise ValueError('FAT32 observation request exceeds its size limit')
 print(json.dumps(observe_fat32(load_json(raw),case_id=CASE_ID),sort_keys=True,allow_nan=False))
except Exception as error:
 print(json.dumps({'schema':1,'state':'refused','error_type':type(error).__name__},sort_keys=True))
 raise SystemExit(1)
'''


def read_fat32_geometry(lifecycle, label, python):
    inputs = lifecycle.inputs
    request = {'owner': lifecycle.owner, 'archive': str(inputs.tools_archive), 'archive_sha256': inputs.tools_sha256,
               'source': str(lifecycle.source), 'point': lifecycle.mountpoint}
    program = administrator_fat32_source(lifecycle.case.recipe['id'])
    argv = [*lifecycle.sudo, python, '-I', '-S', '-B', '-c', program]
    return load_json(lifecycle.native(label, argv, control_input=json_bytes(request)))


class DragonFlyFat32(BSDVeraCryptRefusal):
    dragonfly_filesystem = 'fat32'
    image_bytes = IMAGE_BYTES
    payload_name = 'exchange.txt'
    payload_bytes = b'Lurker DragonFly FAT32 exchange fixture.\n'

    def exercise(self):
        case = self.case
        secret = secrets.token_urlsafe(24).encode('ascii')
        self.source.parent.mkdir(mode=0o700)
        created = self.terminal('create', 'create', ['--cipher', 'aes', '--filesystem', 'fat32', self.source,
                                cli_size(case.recipe['parameters']['size_gb'])], secret)
        case.check('create-exit', created['exit'])
        self.original = self.source_record()
        case.check('created-source-owned', True)
        case.check('create-left-no-attachment', self.released('created'))
        observed = None
        payload_hash = hashlib.sha256(self.payload_bytes).hexdigest()
        for phase in ('write', 'reopen'):
            opened = self.terminal(phase, 'mount', [self.source, self.mountpoint], secret)
            case.check(phase + '-exit', opened['exit'])
            self.volume = self.observe(phase + '-mounted')
            geometry = read_fat32_geometry(self, phase + '-fat32', self.python)
            case.add_evidence(phase + '-fat32-geometry', geometry)
            case.check(phase + '-native-fat32-match', geometry['image_bytes'] == IMAGE_BYTES
                       and geometry['uid'] == self.identity.uid and geometry['gid'] == os.getgid()
                       and 0 < geometry['total_bytes'] < IMAGE_BYTES
                       and geometry['cluster_bytes'] >= case.recipe['parameters']['minimum_cluster_bytes']
                       and geometry['data_offset_bytes'] % 4096 == 0 and observed in (None, geometry))
            observed = geometry
            content = self.payload(self.volume, write=phase == 'write')
            case.add_evidence(phase + '-exchange-payload', {'sha256': content})
            case.check(phase + '-payload-match', content == payload_hash)
            case.command(phase + '-close-exit', self.close_argv(), case.work, self.environment)
            case.check(phase + '-released', self.released(phase + '-closed'))
            self.volume = None
        case.check('original-source-unchanged', self.source_record() == self.original)


def dragonfly_fat32_case(case, inputs, identity, state, owner):
    admit_bsd_veracrypt_case(case, identity, owner, dragonfly_fat32_recipe())
    try:
        python = administrator_python()
    except (OSError, ValueError):
        case.block('setup', {'capability': 'native-administrator-python'})
    lifecycle = DragonFlyFat32(case, inputs, identity, state, owner)
    lifecycle.python = python
    lifecycle.run()
