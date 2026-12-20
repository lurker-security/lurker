"""Copy reviewed native host tools through root-owned, digest-checked staging."""

import hashlib
import inspect
import os
from pathlib import Path
import stat
import subprocess

from lurker_lab.common.records import atomic_json, json_bytes, read_json, sha256_file
from .native_processes import freebsd_executable_users, linux_executable_users
from .profiles import bsd_python


def replacement_required(role, before, digest, artifact):
    if before is None or before["sha256"] != digest:
        return True
    if role == "linux-filesystem":
        # Build finds the matching notices and source manifest beside this executable.
        return before["link"] != str(artifact)
    return role == "freebsd-guardian" and before["link"] is not None


ROOT_INSTALL = r'''
import hashlib,json,os,platform,shutil,stat,subprocess,sys,tempfile
from pathlib import Path,PurePosixPath
# NATIVE_PROCESS_HELPERS
assert os.getuid()==0
data=json.loads(sys.stdin.buffer.read(2*1024**2))
assert set(data)=={'schema','role','binary','files','source','lock'} and data['schema']==1
targets={'linux-filesystem':('/usr/local/libexec/lurker-fs','lurker-fs'),
         'linux-ufs2':('/usr/local/bin/fuse-ufs','fuse-ufs'),
         'linux-ufs-formatter':('/usr/local/bin/makefs-freebsd','makefs-freebsd'),
         'gentoo-wtype':('/usr/local/bin/wtype','wtype'),
         'freebsd-guardian':('/usr/local/sbin/lklfuse-host-guardian','lklfuse')}
target_name,binary=targets[data['role']]
assert platform.system()==('FreeBSD' if data['role']=='freebsd-guardian' else 'Linux')
assert data['binary']==binary and binary in data['files']
def digest(path):
 h=hashlib.sha256()
 with open(path,'rb') as stream:
  for block in iter(lambda:stream.read(1024**2),b''):h.update(block)
 return h.hexdigest()
def trusted(path):
 path=Path(path)
 for value in [path,*path.parents]:
  info=value.lstat()
  assert info.st_uid==0 and (stat.S_ISLNK(info.st_mode) or not info.st_mode&0o022), 'unsafe administrator-owned path: '+str(value)
  if stat.S_ISLNK(info.st_mode):trusted(value.resolve(strict=True))
def protected_directory(path,mode=0o755):
 path=Path(path)
 if not path.exists():
  protected_directory(path.parent)
  path.mkdir(mode=mode)
  path.chmod(mode)
 trusted(path)
 assert path.is_dir()
 return path
trusted('/var/db/lurker-lab/active')
owner=json.loads(Path('/var/db/lurker-lab/active/owner.json').read_text())
assert owner==data['lock'] and Path('/var/db/lurker-lab/active/token').read_text().strip()==owner['token']
assert owner['uid']>0
files=data['files']
assert 0<len(files)<=20000
for name,record in files.items():
 path=PurePosixPath(name)
 assert not path.is_absolute() and '..' not in path.parts and str(path)==name and name!='.'
 assert set(record)=={'sha256','bytes'} and record['bytes']>=0
 assert len(record['sha256'])==64 and all(c in '0123456789abcdef' for c in record['sha256'])
identity={'schema':1,'role':data['role'],'binary':binary,'files':files}
encoded=(json.dumps(identity,sort_keys=True,separators=(',',':'))+'\n').encode()
key=hashlib.sha256(encoded).hexdigest()
parent=protected_directory('/usr/local/share/lurker-lab/'+data['role'])
destination=parent/key
if not destination.exists():
 stage=Path(tempfile.mkdtemp(prefix='.install-',dir=parent))
 try:
  source=Path(data['source'])
  assert source.is_absolute()
  for name,record in sorted(files.items()):
   original=source/name
   descriptor=os.open(original,os.O_RDONLY|os.O_NOFOLLOW)
   with os.fdopen(descriptor,'rb') as incoming:
    info=os.fstat(incoming.fileno())
    assert stat.S_ISREG(info.st_mode) and info.st_uid==owner['uid'] and info.st_size==record['bytes']
    output=stage/name
    output.parent.mkdir(parents=True,exist_ok=True)
    with output.open('xb') as outgoing:
     shutil.copyfileobj(incoming,outgoing)
     outgoing.flush();os.fsync(outgoing.fileno())
   assert digest(output)==record['sha256'], 'staged input digest mismatch'
   output.chmod(0o555 if name==binary else 0o444)
  (stage/'.installation.json').write_bytes(encoded)
  (stage/'.installation.json').chmod(0o444)
  for directory in sorted(stage.rglob('*')):
   if directory.is_dir():directory.chmod(0o755)
  stage.chmod(0o755)
  os.rename(stage,destination)
 finally:
  if stage.exists():shutil.rmtree(stage)
trusted(destination)
assert (destination/'.installation.json').read_bytes()==encoded
for name,record in files.items():
 installed=destination/name
 trusted(installed)
 assert installed.is_file() and not installed.is_symlink() and installed.stat().st_size==record['bytes']
 assert digest(installed)==record['sha256'], 'protected input digest mismatch'
target=Path(target_name)
protected_directory(target.parent)
before=None
if target.exists() or target.is_symlink():
 trusted(target)
 assert target.is_file()
 before={'sha256':digest(target),'mode':target.stat().st_mode&0o777,
         'link':os.readlink(target) if target.is_symlink() else None}
regular_target=data['role']=='freebsd-guardian'
changed=replacement_required(data['role'],before,files[binary]['sha256'],destination/binary)
if changed and before and data['role']=='linux-ufs-formatter':
 raise ValueError('an administrator supplied a UFS formatter before publication')
if changed and before and data['role']=='gentoo-wtype':
 raise ValueError('an administrator supplied wtype before publication')
backup=None
if changed:
 if before:
  inode=target.stat()
  identity=(inode.st_dev,inode.st_ino)
  if platform.system()=='Linux':active=linux_executable_users(identity,binary)
  else:
   observed=subprocess.run(['/usr/bin/procstat','--libxo','json','-a','-b'],capture_output=True,text=True,check=True,timeout=30)
   active=freebsd_executable_users(json.loads(observed.stdout),identity,binary)
  assert not active, 'host tool is still running: '+str(active)
  backups=protected_directory('/var/db/lurker-lab/install-backups/'+data['role'],0o700)
  backup=backups/before['sha256']
  if not backup.exists():
   with target.open('rb') as incoming,backup.open('xb') as outgoing:shutil.copyfileobj(incoming,outgoing)
   backup.chmod(0o500)
  trusted(backup)
  assert digest(backup)==before['sha256']
 stage=Path(tempfile.mkdtemp(prefix='.lurker-install-',dir=target.parent))
 candidate=stage/target.name
 try:
  if regular_target:
   with (destination/binary).open('rb') as incoming,candidate.open('xb') as outgoing:
    shutil.copyfileobj(incoming,outgoing)
    outgoing.flush();os.fsync(outgoing.fileno())
   assert digest(candidate)==files[binary]['sha256']
   candidate.chmod(0o555)
  else:
   candidate.symlink_to(destination/binary)
  os.replace(candidate,target)
 finally:
  candidate.unlink(missing_ok=True)
  stage.rmdir()
trusted(target)
assert not regular_target or (target.is_file() and not target.is_symlink() and target.stat().st_mode&0o111)
assert data['role']!='linux-filesystem' or target.readlink()==destination/binary
assert digest(target)==files[binary]['sha256']
receipt={'schema':1,'role':data['role'],'path':str(target),'artifact':key,'before':before,
         'sha256':files[binary]['sha256'],'changed':changed,'backup':str(backup) if backup else None,
         'manifest':str(destination/'.installation.json')}
receipt_path=Path('/var/db/lurker-lab')/(data['role']+'-installation.json')
with tempfile.NamedTemporaryFile(dir=receipt_path.parent,delete=False) as output:
 temporary=Path(output.name)
 output.write((json.dumps(receipt,sort_keys=True)+'\n').encode());output.flush();os.fsync(output.fileno())
temporary.chmod(0o644)
os.replace(temporary,receipt_path)
print(json.dumps(receipt,sort_keys=True))
'''.replace("# NATIVE_PROCESS_HELPERS", "\n".join(map(inspect.getsource, (
    replacement_required, freebsd_executable_users, linux_executable_users))))


def artifact_inventory(directory):
    directory = Path(directory)
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError("host artifact must be a directory")
    files = {}
    for path in sorted(directory.rglob("*")):
        if path.is_symlink():
            raise ValueError("host artifact cannot contain symbolic links")
        if path.is_dir():
            continue
        if not path.is_file():
            raise ValueError("host artifact cannot contain special files")
        files[str(path.relative_to(directory))] = {"sha256": sha256_file(path), "bytes": path.stat().st_size}
    if not files or ".installation.json" in files:
        raise ValueError("invalid host artifact inventory")
    return files


def trusted_path(path):
    path = Path(path)
    for value in [path, *path.parents]:
        info = value.lstat()
        if info.st_uid != 0 or (not stat.S_ISLNK(info.st_mode) and info.st_mode & 0o022):
            raise ValueError(f"unsafe administrator-owned path: {value}")
        if stat.S_ISLNK(info.st_mode):
            trusted_path(value.resolve(strict=True))


def observe_installation(role, binary):
    paths = {"linux-filesystem": ("/usr/local/libexec/lurker-fs", "lurker-fs"),
             "linux-ufs2": ("/usr/local/bin/fuse-ufs", "fuse-ufs"),
             "linux-ufs-formatter": ("/usr/local/bin/makefs-freebsd", "makefs-freebsd"),
             "gentoo-wtype": ("/usr/local/bin/wtype", "wtype"),
             "freebsd-guardian": ("/usr/local/sbin/lklfuse-host-guardian", "lklfuse")}
    target, expected = paths[role]
    if binary != expected:
        raise ValueError("unexpected host artifact executable")
    receipt_path = Path("/var/db/lurker-lab") / (role + "-installation.json")
    if not receipt_path.exists():
        return None
    trusted_path(receipt_path)
    receipt = read_json(receipt_path)
    manifest_path = Path(receipt["manifest"])
    trusted_path(manifest_path)
    if hashlib.sha256(manifest_path.read_bytes()).hexdigest() != receipt["artifact"]:
        raise ValueError("protected host artifact manifest digest mismatch")
    manifest = read_json(manifest_path)
    if manifest["role"] != role or manifest["binary"] != binary or receipt["path"] != target:
        raise ValueError("protected host artifact identity mismatch")
    for name, record in manifest["files"].items():
        relative = Path(name)
        if relative.is_absolute() or ".." in relative.parts:
            raise ValueError("unsafe protected artifact path")
        path = manifest_path.parent / relative
        trusted_path(path)
        if path.is_symlink() or not path.is_file() or path.stat().st_size != record["bytes"] or sha256_file(path) != record["sha256"]:
            raise ValueError("protected host artifact file digest mismatch")
    trusted_path(target)
    if sha256_file(target) != manifest["files"][binary]["sha256"] or sha256_file(target) != receipt["sha256"]:
        raise ValueError("installed host executable digest mismatch")
    return receipt


def install(role, binary, output, lock, identity, journal, *, retained=False):
    expected_system = {"linux-filesystem": "Linux", "linux-ufs2": "Linux", "linux-ufs-formatter": "Linux",
                       "gentoo-wtype": "Linux", "freebsd-guardian": "FreeBSD"}[role]
    if identity.system != expected_system:
        raise ValueError("host artifact role differs from the native operating system")
    python = bsd_python("freebsd") if identity.system == "FreeBSD" else "/usr/bin/python3"
    trusted_path(python)
    if not os.access(python, os.X_OK):
        raise ValueError("administrator-controlled native Python is unavailable")
    source = Path(output).resolve()
    if retained:
        manifest_path = source / ".installation.json"
        trusted_path(manifest_path)
        manifest = read_json(manifest_path)
        if (role != "freebsd-guardian" or manifest["role"] != role or manifest["binary"] != binary
                or source.name != sha256_file(manifest_path)):
            raise ValueError("invalid retained FreeBSD guardian artifact")
        files = manifest["files"]
    else:
        files = artifact_inventory(output)
    request = {"schema": 1, "role": role, "binary": binary, "source": str(source), "files": files, "lock": lock}
    record = {"id": "install-" + role, "owner": "root", "request": request,
              "request_sha256": hashlib.sha256(json_bytes(request)).hexdigest(), "status": "started"}
    path = Path(journal) / ("install-" + role + ".json")
    atomic_json(path, record)
    result = subprocess.run([identity.sudo, "-n", python, "-I", "-S", "-c", ROOT_INSTALL],
                            input=json_bytes(request), capture_output=True, timeout=300)
    if result.returncode:
        record.update(status="failed", exit=result.returncode, error=result.stderr.decode(errors="replace")[-4000:])
        atomic_json(path, record)
        raise RuntimeError(f"protected host installation failed: {record['error']}")
    import json
    receipt = json.loads(result.stdout)
    record.update(status="ready", observed=receipt)
    atomic_json(path, record)
    return record
