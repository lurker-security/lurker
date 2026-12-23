"""Native GELI reader fixture; this module provides no installed product credit."""

import inspect

from lurker_lab.common.records import reject_constant, unique_object
from lurker_lab.suites.bundles import load_json
from .freebsd_geli_profile import decode_geli_smoke_profile, read_geli_smoke_profile
from .freebsd_geli_identity import freebsd_geli_identity
from .freebsd_md_identity import freebsd_md_identity
from .freebsd_ufs2_identity import freebsd_ufs2_identity
from lurker_lab.suites.linux.linux_guard import save_record
from lurker_lab.common.checks.native_probe import NativeProbeTimeout, native_query
from lurker_lab.suites.packages.pkg_guard import boot_fields, boot_matches, guard_owner, root_directory, root_path


def private_geli_operation(root, device, action, credential):
    import re
    import subprocess
    if not isinstance(device, str) or re.fullmatch(r'md(?:0|[1-9][0-9]{0,7})', device) is None:
        raise ValueError('native GELI control requires its admitted MD provider')
    if (action not in ('init', 'attach') or not isinstance(credential, bytes)
            or re.fullmatch(rb'[A-Za-z0-9_-]{32,128}', credential) is None):
        raise ValueError('native GELI control requires its fixed action and private generated credential')
    options = ['-B', 'none', '-e', 'AES-XTS', '-l', '256', '-s', '4096', '-i', '600000', '-J', '-']
    argv = ['/sbin/geli', action] + (options if action == 'init' else ['-j', '-']) + ['/dev/' + device]
    root = root_path(root, True)
    save_record(root / (action + '-intent.json'), {'schema': 1, 'argv': argv, 'output': 'discard', 'credential': 'memory-only'})
    process = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                               close_fds=True, env={'PATH': '/sbin:/bin:/usr/sbin:/usr/bin', 'LC_ALL': 'C', 'TZ': 'UTC'})
    activity = {'schema': 1, 'pid': process.pid}
    try:
        save_record(root / (action + '-process.json'), activity)
        process.communicate(input=credential + b'\n', timeout=60)
    except BaseException:
        if process.poll() is None:
            _probe_children.append(process)
        raise
    if not process.stdin.closed:
        raise ValueError('native GELI credential input is not closed')
    value = {'schema': 1, 'pid': process.pid, 'exit': process.returncode, 'stdin_closed': True, 'output': 'discard'}
    save_record(root / (action + '-terminal.json'), value)
    return value


def geli_profile_control(request):
    import os
    from pathlib import Path
    import platform
    import re
    import secrets
    if (platform.system() != 'FreeBSD' or not isinstance(request, dict) or set(request) != {'schema', 'lock'}
            or type(request['schema']) is not int or request['schema'] != 1):
        raise ValueError('native GELI control requires its fixed FreeBSD request')
    owner = guard_owner(request['lock'])
    base = root_directory('/srv/build/lurker/protected/lab/geli-profile-controls', 0o755)
    root = base / owner['token']
    root.mkdir(mode=0o700)
    root_path(root, True)
    for name in ('/sbin/mdconfig', '/sbin/geli', '/sbin/sysctl', '/sbin/kldstat', '/sbin/geom', '/sbin/newfs', '/sbin/dumpfs'):
        root_path(Path(name).resolve(strict=True))
        root_path(Path(name).parent, True)
    image = root / 'image'
    source_identity = device = before = None
    uncertain = md_pending = crypto_pending = crypto_active = False
    counter = 0
    value = {'schema': 1, 'scope': 'native-freebsd-geli-profile-control', 'product_qualification': False,
             'status': 'FAIL', 'clean': False, 'root': str(root)}
    def stable(info):
        return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid, info.st_nlink, info.st_size)
    def query(name, argv):
        nonlocal counter, uncertain
        counter += 1
        uncertain = True
        result = native_query(root, str(counter) + '-' + name, argv, timeout=60, limit=32*1024*1024)
        uncertain = False
        if result['exit'] != 0 or Path(result['stderr']['path']).stat().st_size:
            raise ValueError('fixed native GELI control command refused')
        return Path(result['stdout']['path']).read_bytes()
    def md_owned():
        raw = query('md-owner', ['/sbin/geom', 'md', 'list', device]).decode('utf-8', 'strict')
        expected = dict(zip(('device', 'inode', 'mode', 'uid', 'gid', 'links', 'bytes'), source_identity))
        value['md_identity'] = freebsd_md_identity(raw, device, expected)
        if stable(image.lstat()) != source_identity:
            raise ValueError('native GELI control MD does not bind its original private image')
    def geli_owned():
        md_owned()
        raw = query('geli-owner', ['/sbin/geom', 'eli', 'list', device + '.eli']).decode('utf-8', 'strict')
        value['geli_identity'] = freebsd_geli_identity(raw, device, source_identity[-1])
    try:
        query('geli-module', ['/sbin/kldstat', '-q', '-m', 'g_eli'])
        before = query('geom-before', ['/sbin/sysctl', '-b', 'kern.geom.confxml'])
        descriptor = os.open(image, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            os.ftruncate(descriptor, 536870912)
            source_identity = stable(os.fstat(descriptor))
        finally:
            os.close(descriptor)
        save_record(root / 'claim.json', {'schema': 1, 'lock': owner, 'image': str(image), 'identity': source_identity})
        md_pending = True
        raw = query('md-attach', ['/sbin/mdconfig', '-a', '-t', 'vnode', '-f', str(image), '-S', '512'])
        name = raw.decode('ascii', 'strict').strip()
        if re.fullmatch(r'md[0-9]{1,8}', name) is None:
            raise ValueError('native GELI control attachment has unknown ownership')
        device = name
        md_owned()
        md_pending = False
        credential = secrets.token_urlsafe(32).encode('ascii')
        initialized = private_geli_operation(root, device, 'init', credential)
        value['init'] = initialized
        if initialized['exit'] != 0:
            raise ValueError('native GELI initialization refused')
        md_owned()
        crypto_pending = True
        attached = private_geli_operation(root, device, 'attach', credential)
        value['attach'] = attached
        if attached['exit'] != 0:
            raise ValueError('native GELI attachment is unproven')
        crypto_active, crypto_pending = True, False
        geli_owned()
        query('ufs2-format', ['/sbin/newfs', '-O', '2', '/dev/' + device + '.eli'])
        raw = query('ufs2-superblock', ['/sbin/dumpfs', '-s', '/dev/' + device + '.eli']).decode('utf-8', 'strict')
        value['ufs2_identity'] = freebsd_ufs2_identity(raw, value['geli_identity']['bytes'])
        geli_owned()
        query('geli-detach', ['/sbin/geli', 'detach', '/dev/' + device + '.eli'])
        crypto_active = False
        value['geli_detached'] = True
        md_owned()
        query('md-detach', ['/sbin/mdconfig', '-d', '-u', device])
        device = None
        value['md_detached'] = True
        descriptor = os.open(image, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            value['profile'] = read_geli_smoke_profile(descriptor)
            packet = bytearray(os.pread(descriptor, 512, 536870912 - 512))
            packet[111] ^= 1
            rejected = False
            try:
                decode_geli_smoke_profile(bytes(packet), 536870912)
            except ValueError:
                rejected = True
            if not rejected:
                raise ValueError('native GELI corrupted metadata was not refused')
            value['changed_checksum_refused'] = True
        finally:
            os.close(descriptor)
        value['status'] = 'PASS'
    except Exception as error:
        value.update(error_type=type(error).__name__, error='native GELI profile control is unproven')
    finally:
        try:
            if uncertain or md_pending or crypto_pending or any(child.poll() is None for child in _probe_children):
                raise ValueError('native GELI control retains an uncertain original command')
            if crypto_active:
                geli_owned()
                query('geli-detach-cleanup', ['/sbin/geli', 'detach', '/dev/' + device + '.eli'])
                crypto_active = False
                value['geli_detached'] = True
            if device is not None:
                md_owned()
                query('md-detach-cleanup', ['/sbin/mdconfig', '-d', '-u', device])
                value['md_detached'] = True
            if source_identity is not None:
                if stable(image.lstat()) != source_identity:
                    raise ValueError('native GELI control source changed before retirement')
                image.unlink()
                value['image_removed'] = True
            after = query('geom-after', ['/sbin/sysctl', '-b', 'kern.geom.confxml'])
            value['inventory_restored'] = after == before if before is not None else None
            value['clean'] = (value['inventory_restored'] is True
                              or before is None and source_identity is None and device is None and not image.exists())
        except Exception as error:
            value['cleanup_error_type'] = type(error).__name__
        if not value['clean'] and value['status'] == 'PASS':
            value.update(status='FAIL', error='native GELI profile control cleanup is unproven')
        guard_owner(owner)
        save_record(root / 'result.json', value)
    return value


def administrator_geli_profile_control_source():
    source = 'import json,os,sys,time\nfrom pathlib import Path\n_probe_children=[]\n'
    source += '\n'.join(inspect.getsource(function) for function in
        (unique_object, reject_constant, load_json, root_path, root_directory, boot_fields, boot_matches, guard_owner,
         save_record, NativeProbeTimeout, native_query, decode_geli_smoke_profile, read_geli_smoke_profile,
         freebsd_md_identity, freebsd_geli_identity, freebsd_ufs2_identity, private_geli_operation, geli_profile_control))
    source += '''
try:
 raw=sys.stdin.buffer.read(16385)
 if len(raw)>16384:raise ValueError('native GELI control request exceeds its bound')
 print(json.dumps(geli_profile_control(load_json(raw)),sort_keys=True,allow_nan=False),flush=True)
except Exception as error:
 print(json.dumps({'schema':1,'status':'refused','error_type':type(error).__name__,'clean':False}),flush=True)
finally:
 while any(child.poll() is None for child in _probe_children):time.sleep(0.05)
'''
    if len(source.encode()) >= 128*1024:
        raise ValueError('native GELI control source exceeds its bound')
    return source
