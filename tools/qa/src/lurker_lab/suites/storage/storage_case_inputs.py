"""Admit storage workload inputs before any encrypted fixture mutation."""

import hashlib
import os
from pathlib import Path
import stat

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.fixtures import validate_lock
from lurker_lab.common.mount_paths import open_mount_directory
from .payload_inputs import load_payload_inputs
from .payload_spec import storage_sources
from .reader_seeds import BUNDLE_BYTES, BUNDLE_SHA256


def require_sqlite_runtime(case, inputs, environment):
    runtime = case.operation('sqlite-runtime', [inputs.tools['python'], '-I', '-S', '-B', '-c', 'import sqlite3'],
                             case.work, environment, timeout_seconds=30)
    if runtime['status'] == 'completed' and runtime['exit'] != 0 and not case.retained:
        case.block('setup', {'capability': 'python.sqlite3', 'problem': 'sqlite-runtime-unavailable'})
    case.check('sqlite-runtime-ready', runtime['status'] == 'completed' and runtime['exit'] == 0 and not case.retained,
               argv=runtime['argv'], exit_value=runtime['exit'], duration_ms=runtime['duration_ms'],
               log=runtime['published_log'], failure_reason='timeout' if runtime['status'] == 'timeout' else 'assertion')


def bounded_storage_input(root,name,limit):
    if (type(limit) is not int or not 1<=limit<=3*1024*1024 or not isinstance(name,str)
            or name not in {'fixtures.json', 'fixtures/'+BUNDLE_SHA256,
                            *('fixtures/'+pin['sha256'] for pin in storage_sources().values())}):
        raise ValueError('storage input read differs from its fixed bounded names')
    parent=open_mount_directory(str(Path(root)))
    try:
        parts=name.split('/')
        if len(parts)==2:
            child=os.open(parts[0],os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent)
            os.close(parent);parent=child
        descriptor=os.open(parts[-1],os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent)
        try:
            before=os.fstat(descriptor)
            if (not stat.S_ISREG(before.st_mode) or before.st_nlink!=1 or before.st_size>limit
                    or before.st_uid!=os.getuid() or before.st_mode&0o022):
                raise ValueError('storage input has an unsafe bounded regular-file identity')
            data=bytearray()
            while len(data)<=limit:
                block=os.read(descriptor,min(1024*1024,limit+1-len(data)))
                if not block:break
                data.extend(block)
            stable=lambda info:(info.st_dev,info.st_ino,info.st_uid,info.st_gid,info.st_mode,info.st_nlink,
                                info.st_size,info.st_mtime_ns,info.st_ctime_ns)
            if (len(data)!=before.st_size or stable(before)!=stable(os.fstat(descriptor))
                    or stable(before)!=stable(os.stat(parts[-1],dir_fd=parent,follow_symlinks=False))):
                raise ValueError('storage input changed during its bounded read')
            return bytes(data)
        finally:os.close(descriptor)
    finally:os.close(parent)


def macos_input_directory(case, archive):
    # The configured site prefix may be an alias. Bind only its round
    # directory to the already admitted physical case path. Leave every
    # component below it to the descriptor-based no-follow checks.
    path = Path(archive)
    job = case.work.parent.parent
    if (case.work.parent.name != 'cases' or not path.is_absolute() or '..' in path.parts
            or path.parts[-2:] != (job.name, 'inputs')
            or not os.path.samestat(path.parent.lstat(), job.lstat())):
        raise ValueError('Mac storage inputs differ from the admitted round directory')
    return job / 'inputs'


def prepare_storage_case_inputs(case,archive):
    case.guard();pins=storage_sources()
    operation = case.recipe.get('operation')
    host, identifier = case.recipe.get('host'), case.recipe.get('id')
    bsd_lifecycle = (host == 'dragonflybsd' and (identifier, operation) in {
                         ('Y07', 'dragonfly-combined-reboot'),
                         ('Y04', 'dragonfly-preferences'), ('Y06', 'dragonfly-folder-lifecycle'), ('R03', 'dragonfly-folder-lifecycle'),
                     }
                     or identifier == 'R03' and (host, operation) in {
                         ('freebsd', 'freebsd-preferences'), ('netbsd', 'netbsd-preferences'),
                         ('openbsd', 'openbsd-preferences'),
                     }
                     or identifier == 'V02' and operation in {
                         'freebsd-preferences', 'netbsd-preferences', 'openbsd-preferences', 'dragonfly-preferences',
                     })
    bsd_veracrypt = (operation == 'bsd-veracrypt-profile'
                    and (identifier == 'V01' and host in {'freebsd', 'openbsd', 'dragonflybsd'}
                         or host == 'dragonflybsd' and identifier in {'Y01', 'Y02'}))
    cgd_wedge = operation == 'netbsd-cgd-partition' and host == 'netbsd' and identifier in {'N02', 'V01'}
    luks1_partition = operation == 'dragonfly-luks1-partition' and host == 'dragonflybsd' and identifier == 'V01'
    raid1c = host == 'openbsd' and (identifier, operation) in {
        ('V01', 'openbsd-raid1c-metadata'), ('V10', 'openbsd-raid1c-reboot'),
    }
    if (os.geteuid()==0 or os.getuid()!=os.geteuid() or case.status!='PASS' or case.retained
            or (not (bsd_lifecycle or bsd_veracrypt or cgd_wedge or luks1_partition or raid1c) and operation not in {'cli-storage','helper-storage','desktop-storage','linux-ufs1-file',
                                                        'fedora-ufs2-namespace','gentoo-ufs1-device','debian-ufs2-helper','linux-luks-device',
                                                        'linux-ufs2-namespace','linux-directory-lifecycle',
                                                        'macos-native-reopen','macos-image-storage','macos-veracrypt-storage',
                                                        'macos-ext4-storage','macos-partition-storage','macos-directory-storage',
                                                        'macos-directory-backing',
                                                        'linux-userspace-veracrypt-file','linux-cross-mode','freebsd-guardian-storage',
                                                        'freebsd-geli-partition-storage','freebsd-veracrypt-partition-storage',
                                                        'openbsd-crypto-device','openbsd-raid1c-device','freebsd-geli-reboot',
                                                        'linux-storage-reboot','linux-directory-reboot',
                                                        'netbsd-storage-reboot','netbsd-directory-reboot',
                                                        'openbsd-storage-reboot','openbsd-directory-reboot',
                                                        'dragonfly-storage-reboot',
                                                        'dragonfly-directory-reboot','freebsd-directory-reboot',
                                                        'bsd-veracrypt-reboot'})
            or json_bytes(case.recipe['parameters'].get('inputs'))!=json_bytes(pins)
            or case.recipe['assertions'][len(case.steps)]['id']!='pinned-inputs-match'):
        raise ValueError('storage inputs require the original installed case and its next frozen assertion')
    stage='fixture-lock';content={};lock=None
    try:
        if host == 'macos':
            archive = macos_input_directory(case, archive)
        packet=bounded_storage_input(archive,'fixtures.json',32768)
        if hashlib.sha256(packet).hexdigest()!=case.plan['fixtures_sha256']:
            raise ValueError('storage fixture lock changed after plan freezing')
        lock=load_json(packet)
        if (not isinstance(lock,dict) or lock.get('kind')!='qualification' or not isinstance(lock.get('payloads'),dict)
                or lock['payloads'].keys()!=pins.keys()):
            raise ValueError('storage case lacks its complete qualification fixture lock')
        files={};stage='payload-bytes'
        for name,pin in pins.items():
            record=lock['payloads'][name]
            if not isinstance(record,dict) or type(record.get('available')) is not bool:
                raise ValueError('storage fixture availability is not a Boolean observation')
            if record['available']:
                data=bounded_storage_input(archive,'fixtures/'+pin['sha256'],pin['bytes'])
                if len(data)!=pin['bytes'] or hashlib.sha256(data).hexdigest()!=pin['sha256']:
                    raise ValueError('storage payload differs from its fixed identity')
                content[name]=data;files['fixtures/'+pin['sha256']]=data
        reader_lock = lock.get('reader_seeds')
        if isinstance(reader_lock, dict) and reader_lock.get('available') is True:
            reader_path = 'fixtures/' + BUNDLE_SHA256
            files[reader_path] = bounded_storage_input(archive, reader_path, BUNDLE_BYTES)
        validate_lock(lock,files)
        expected_names = {path.removeprefix('fixtures/') for path in files}
        stage='payload-inventory';directory=open_mount_directory(str(Path(archive)/'fixtures'))
        try:
            names=set()
            with os.scandir(directory) as entries:
                for entry in entries:
                    names.add(entry.name)
                    if len(names)>len(expected_names):raise ValueError('storage fixture inventory has additional entries')
            if names!=expected_names:
                raise ValueError('storage fixture inventory differs from its frozen available inputs')
        finally:os.close(directory)
    except (OSError,ValueError,TypeError,KeyError,RecursionError):
        case.add_evidence('storage-inputs-validation',{'valid':False,'stage':stage,'expected':pins})
        case.check('pinned-inputs-match',False)
    missing=sorted(set(pins)-set(content))
    if missing:
        case.block('setup',{'capability':'storage-pinned-inputs','missing':missing,
                            'problem':'pinned-input-unavailable','fixture_lock_sha256':case.plan['fixtures_sha256']})
    target=case.work/'storage-inputs'
    # Never replace a prior materialization, including a partially written one.
    target.mkdir(mode=0o700)
    try:
        for name,data in content.items():
            descriptor=os.open(target/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
            with os.fdopen(descriptor,'wb') as stream:stream.write(data);stream.flush();os.fsync(stream.fileno())
        descriptor=open_mount_directory(str(target))
        try:os.fsync(descriptor)
        finally:os.close(descriptor)
        verified=load_payload_inputs(str(target))
        if verified!=content:raise ValueError('materialized storage input changed')
    except (OSError,ValueError,TypeError):
        case.add_evidence('storage-inputs-materialization',{'valid':False,'expected':pins})
        case.check('pinned-inputs-match',False)
    case.add_evidence('storage-inputs-validation',{'valid':True,'fixture_lock_sha256':case.plan['fixtures_sha256'],'inputs':pins})
    case.check('pinned-inputs-match',True)
    return target
