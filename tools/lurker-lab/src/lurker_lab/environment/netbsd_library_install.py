"""Install native NetBSD libraries with root-owned backups and a recovery journal."""

import hashlib
import inspect
import json
import os
from pathlib import Path
import re
import subprocess

from lurker_lab.common.records import atomic_json, json_bytes, read_json, sha256_file
from .native_processes import netbsd_library_mappings
from .netbsd import NATIVE_PYTHON
from .netbsd_library_transaction import BACKUPS, NAMES, rollback_selection, validate
from .protected_install import artifact_inventory, trusted_path


PREFIX = Path("/usr/local/share/lurker-lab/netbsd-fuse")
RECEIPT = Path("/var/db/lurker-lab/netbsd-fuse-installation.json")


def observe():
    if not RECEIPT.exists():
        return None
    trusted_path(RECEIPT)
    record = validate(read_json(RECEIPT))
    key = record["artifact"]
    if record["status"] != "installed" or not re.fullmatch(r"[a-f0-9]{64}", key):
        raise ValueError("invalid protected NetBSD library artifact identity")
    manifest_path = PREFIX / key / ".installation.json"
    if record["manifest"] != str(manifest_path):
        raise ValueError("protected NetBSD library manifest has an unexpected path")
    trusted_path(manifest_path)
    if sha256_file(manifest_path) != key:
        raise ValueError("protected NetBSD library manifest digest mismatch")
    manifest = read_json(manifest_path)
    if manifest["schema"] != 1 or manifest["role"] != "netbsd-fuse" or not set(NAMES).issubset(manifest["files"]):
        raise ValueError("protected NetBSD library manifest has an incomplete native inventory")
    for name, item in manifest["files"].items():
        relative = Path(name)
        if relative.is_absolute() or ".." in relative.parts or str(relative) != name or name == ".":
            raise ValueError("unsafe protected NetBSD library artifact path")
        path = manifest_path.parent / relative
        trusted_path(path)
        if path.is_symlink() or not path.is_file() or path.stat().st_size != item["bytes"] or sha256_file(path) != item["sha256"]:
            raise ValueError("protected NetBSD library artifact digest mismatch")
    for name, item in record["libraries"].items():
        alias, target = Path(item["alias"]), Path(item["target"])
        trusted_path(alias)
        trusted_path(target)
        if alias.resolve(strict=True) != target or target.is_symlink():
            raise ValueError("installed native NetBSD library alias changed")
        link = os.readlink(alias) if alias.is_symlink() else None
        info = target.stat()
        if link != item["alias_link"] or (info.st_uid, info.st_gid, info.st_mode & 0o777) != (item["uid"], item["gid"], item["mode"]):
            raise ValueError("installed native NetBSD library ownership or permissions changed")
        if sha256_file(target) != item["after_sha256"] or item["after_sha256"] != manifest["files"][name]["sha256"]:
            raise ValueError("installed native NetBSD library digest mismatch")
    return record


ROOT_SCRIPT = r'''
import hashlib,json,os,platform,pwd,re,shutil,stat,subprocess,sys,tempfile
from pathlib import Path,PurePosixPath
# FIXED_HELPERS
assert os.getuid()==0 and platform.system()=='NetBSD'
os.environ['LC_ALL']='C'
data=json.loads(sys.stdin.buffer.read(2*1024**2))
assert set(data)=={'schema','action','source','files','lock'} and data['schema']==1
assert data['action'] in ('install','recover')
def trusted(path):
 path=Path(path)
 for item in [path,*path.parents]:
  info=item.lstat()
  assert info.st_uid==0 and (stat.S_ISLNK(info.st_mode) or not info.st_mode&0o022), 'unsafe administrator path: '+str(item)
  if stat.S_ISLNK(info.st_mode):trusted(item.resolve(strict=True))
def directory(path,mode=0o755):
 path=Path(path)
 if not path.exists():
  directory(path.parent)
  path.mkdir(mode=mode)
  path.chmod(mode)
 trusted(path)
 assert path.is_dir() and not path.is_symlink()
 return path
def digest(path):
 value=hashlib.sha256()
 with open(path,'rb') as stream:
  for chunk in iter(lambda:stream.read(1024**2),b''):value.update(chunk)
 return value.hexdigest()
def sync_parent(path):
 descriptor=os.open(Path(path).parent,os.O_RDONLY)
 try:os.fsync(descriptor)
 finally:os.close(descriptor)
def write_json(path,value,mode=0o600):
 descriptor,name=tempfile.mkstemp(prefix='.record-',dir=path.parent)
 try:
  with os.fdopen(descriptor,'wb') as stream:
   stream.write((json.dumps(value,sort_keys=True,separators=(',',':'))+'\n').encode())
   stream.flush();os.fchmod(stream.fileno(),mode);os.fsync(stream.fileno())
  os.replace(name,path);sync_parent(path)
 finally:
  if os.path.exists(name):os.unlink(name)
trusted('/var/db/lurker-lab/active')
owner=json.loads(Path('/var/db/lurker-lab/active/owner.json').read_text())
assert owner==data['lock'] and owner['uid']>0
assert Path('/var/db/lurker-lab/active/token').read_text().strip()==owner['token']
transaction=directory('/var/db/lurker-lab/library-transactions',0o700)/'netbsd-fuse.json'
receipt_path=Path('/var/db/lurker-lab/netbsd-fuse-installation.json')
activity_path=transaction.parent/'netbsd-fuse-active.json'
def previous_activity():
 if not activity_path.exists():return None
 trusted(activity_path);value=json.loads(activity_path.read_text())
 assert value['schema']==1 and value['status'] in ('running','installed','rolled-back','recovered'), 'unknown native installer state'
 if value['status']=='running':
  assert value['owner']==owner, 'native library installer belongs to another retained operation'
  installer=value['installer'];pid=installer['pid']
  assert type(pid) is int and pid>0 and installer['signature']
  observed=subprocess.run(['/bin/ps','-p',str(pid),'-o','lstart='],capture_output=True,text=True,timeout=10)
  if observed.returncode or not observed.stdout.strip():
   try:os.kill(pid,0)
   except ProcessLookupError:pass
   else:raise ValueError('cannot verify the retained native library installer identity')
  else:assert observed.stdout.strip()!=installer['signature'], 'native library installer is still live'
 return value
def start_activity(previous):
 signature=subprocess.check_output(['/bin/ps','-p',str(os.getpid()),'-o','lstart='],text=True,timeout=10).strip()
 assert signature
 value={'schema':1,'owner':owner,'status':'running','action':data['action'],
        'installer':{'pid':os.getpid(),'signature':signature},
        'preceding':{name:previous[name] for name in ('owner','status','installer')} if previous else None}
 write_json(activity_path,value)
 return value
def finish_activity(status):
 activity['status']=status;write_json(activity_path,activity)
def current(record):
 result={}
 for name,item in record['libraries'].items():
  alias,target=Path(item['alias']),Path(item['target'])
  trusted(alias);trusted(target)
  assert alias.resolve(strict=True)==target and not target.is_symlink() and target.is_file(), 'native library alias changed'
  link=os.readlink(alias) if alias.is_symlink() else None
  assert link==item['alias_link'], 'native library alias link changed'
  info=target.stat()
  assert (info.st_uid,info.st_gid,stat.S_IMODE(info.st_mode))==(item['uid'],item['gid'],item['mode']), 'native library permissions changed'
  result[name]=digest(target)
 return result
def busy(record):
 mounts=subprocess.run(['/sbin/mount','-t','puffs'],capture_output=True,text=True,timeout=30,check=True)
 assert not mounts.stdout.strip(), 'close native PUFFS mounts before library changes'
 identities=set()
 for item in record['libraries'].values():
  info=Path(item['target']).stat()
  identities.add((os.major(info.st_dev),os.minor(info.st_dev),info.st_ino))
  identities.add(tuple(item['original_identity']))
 rows=subprocess.check_output(['/bin/ps','-ax','-o','pid=','-o','stat=','-o','comm='],text=True,timeout=30).splitlines()
 assert rows, 'native process inventory is empty'
 active=[]
 for row in rows:
  fields=row.split(maxsplit=2)
  assert len(fields)==3 and fields[0].isdigit(), 'native process inventory is incomplete'
  pid=int(fields[0])
  if pid==0 or pid==os.getpid() or fields[1].startswith('Z'):continue
  mapped=subprocess.run(['/usr/bin/pmap','-l',str(pid)],capture_output=True,text=True,timeout=10)
  if mapped.returncode or not mapped.stdout.strip():
   try:os.kill(pid,0)
   except ProcessLookupError:continue
   raise ValueError('cannot verify live native mappings for PID '+str(pid))
  users=netbsd_library_mappings(mapped.stdout,identities)
  if users:active.append({'pid':pid,'mappings':users})
 assert not active, 'native FUSE library users remain live: '+json.dumps(active)
def replace_file(source,target,item,expected):
 trusted(source);trusted(target)
 assert digest(source)==expected
 descriptor,name=tempfile.mkstemp(prefix='.lurker-lab-',dir=Path(target).parent)
 try:
  with os.fdopen(descriptor,'wb') as output,open(source,'rb') as incoming:
   shutil.copyfileobj(incoming,output);output.flush()
   os.fchown(output.fileno(),0,item['gid']);os.fchmod(output.fileno(),item['mode']);os.fsync(output.fileno())
  assert digest(name)==expected
  os.replace(name,target);sync_parent(target)
 finally:
  if os.path.exists(name):os.unlink(name)
def recover(record):
 validate(record)
 assert record['owner']==owner, 'native library transaction belongs to another lock owner'
 restore=rollback_selection(record,current(record))
 for item in record['libraries'].values():
  trusted(item['backup'])
  assert digest(item['backup'])==item['before_sha256'], 'native library backup changed'
 previous=record['previous_receipt']
 if previous:
  trusted(previous['path']);assert digest(previous['path'])==previous['sha256'], 'native receipt backup changed'
 receipt_changed=False
 if receipt_path.exists():
  trusted(receipt_path)
  if not previous or digest(receipt_path)!=previous['sha256']:
   installed=json.loads(receipt_path.read_text())
   assert installed['artifact']==record['artifact'] and installed['owner']==owner, 'native installation receipt changed outside the transaction'
   receipt_changed=True
 else:assert previous is None, 'original native installation receipt is missing'
 if restore:busy(record)
 record['status']='recovering';write_json(transaction,record)
 for name in restore:
  item=record['libraries'][name]
  assert digest(item['target'])==item['after_sha256']
  replace_file(item['backup'],item['target'],item,item['before_sha256'])
 assert all(current(record)[name]==item['before_sha256'] for name,item in record['libraries'].items())
 if receipt_changed:
  if previous:replace_file(previous['path'],receipt_path,{'gid':0,'mode':0o644},previous['sha256'])
  else:receipt_path.unlink();sync_parent(receipt_path)
 record['status']='rolled-back';write_json(transaction,record)
 return {'status':'ready','changed':bool(restore),'restored':restore,'transaction':str(transaction)}
pending=json.loads(transaction.read_text()) if transaction.exists() else None
if pending is not None:
 validate(pending)
 assert pending['status'] in ('prepared','installing','recovering','installed','rolled-back'), 'unknown native transaction state'
unfinished=pending is not None and pending['status'] not in ('installed','rolled-back')
previous=previous_activity()
if unfinished:assert previous is not None and 'installer' in pending, 'retained native transaction has no installer identity'
activity=start_activity(previous)
if data['action']=='recover':
 result=recover(pending) if unfinished else {'status':'ready','changed':False,'transaction':str(transaction)}
 finish_activity('recovered')
 print(json.dumps(result));raise SystemExit(0)
if unfinished:recover(pending)
files=data['files'];assert 0<len(files)<=20000 and set(NAMES).issubset(files)
for name,item in files.items():
 path=PurePosixPath(name)
 assert str(path)==name and name!='.' and not path.is_absolute() and '..' not in path.parts
 assert set(item)=={'sha256','bytes'} and type(item['bytes']) is int and item['bytes']>=0
 assert re.fullmatch('[a-f0-9]{64}',item['sha256'])
manifest={'schema':1,'role':'netbsd-fuse','files':files}
encoded=(json.dumps(manifest,sort_keys=True,separators=(',',':'))+'\n').encode()
key=hashlib.sha256(encoded).hexdigest()
parent=directory('/usr/local/share/lurker-lab/netbsd-fuse');destination=parent/key
if not destination.exists():
 stage=Path(tempfile.mkdtemp(prefix='.install-',dir=parent))
 try:
  source=Path(data['source']);assert source.is_absolute()
  for name,item in sorted(files.items()):
   descriptor=os.open(source/name,os.O_RDONLY|os.O_NOFOLLOW)
   with os.fdopen(descriptor,'rb') as incoming:
    info=os.fstat(incoming.fileno())
    assert stat.S_ISREG(info.st_mode) and info.st_uid==owner['uid'] and info.st_size==item['bytes']
    target=stage/name;target.parent.mkdir(parents=True,exist_ok=True)
    with target.open('xb') as output:
     shutil.copyfileobj(incoming,output);output.flush();os.fsync(output.fileno())
   assert digest(target)==item['sha256'];target.chmod(0o444)
  (stage/'.installation.json').write_bytes(encoded);(stage/'.installation.json').chmod(0o444)
  for path in stage.rglob('*'):
   if path.is_dir():path.chmod(0o755)
  stage.chmod(0o755);os.rename(stage,destination);sync_parent(destination)
 finally:
  if stage.exists():shutil.rmtree(stage)
trusted(destination)
assert (destination/'.installation.json').read_bytes()==encoded
for name,item in files.items():
 path=destination/name;trusted(path)
 assert not path.is_symlink() and path.is_file() and path.stat().st_size==item['bytes'] and digest(path)==item['sha256']
libraries={}
for name in NAMES:
 alias=Path('/usr/lib')/name;trusted(alias);target=alias.resolve(strict=True);trusted(target);info=target.stat()
 old=digest(target)
 libraries[name]={'alias':str(alias),'alias_link':os.readlink(alias) if alias.is_symlink() else None,'target':str(target),
  'before_sha256':old,'after_sha256':files[name]['sha256'],'backup':BACKUPS+'/'+old,
  'mode':stat.S_IMODE(info.st_mode),'uid':info.st_uid,'gid':info.st_gid,
  'original_identity':[os.major(info.st_dev),os.minor(info.st_dev),info.st_ino]}
record={'schema':1,'role':'netbsd-fuse','owner':owner,'artifact':key,'manifest':str(destination/'.installation.json'),
        'libraries':libraries,'status':'prepared','previous_receipt':None,'installer':activity['installer']}
validate(record);changed=[name for name,item in libraries.items() if item['before_sha256']!=item['after_sha256']]
if changed:busy(record)
directory(BACKUPS,0o700)
for item in libraries.values():
 backup=Path(item['backup'])
 if not backup.exists():
  with open(item['target'],'rb') as incoming,backup.open('xb') as output:
   shutil.copyfileobj(incoming,output);output.flush();os.fsync(output.fileno())
  backup.chmod(0o444);sync_parent(backup)
 trusted(backup);assert digest(backup)==item['before_sha256']
if receipt_path.exists():
 trusted(receipt_path);old=digest(receipt_path)
 backup=directory('/var/db/lurker-lab/install-backups/netbsd-fuse-receipts',0o700)/old
 if not backup.exists():
  with open(receipt_path,'rb') as incoming,backup.open('xb') as output:
   shutil.copyfileobj(incoming,output);output.flush();os.fsync(output.fileno())
  backup.chmod(0o444);sync_parent(backup)
 trusted(backup);assert digest(backup)==old
 record['previous_receipt']={'path':str(backup),'sha256':old}
write_json(transaction,record)
try:
 record['status']='installing';write_json(transaction,record)
 for name in changed:
  item=libraries[name];assert current(record)[name]==item['before_sha256']
  replace_file(destination/name,item['target'],item,item['after_sha256'])
 probe="import ctypes\nfor name,symbol,version in [('libpuffs.so.2','puffs_access_abi_version',1),('libperfuse.so.0','perfuse_access_cache_version',1),('librefuse.so.2','refuse_access_policy_version',2)]:\n lib=ctypes.CDLL('/usr/lib/'+name);fn=getattr(lib,symbol);fn.argtypes=[];fn.restype=ctypes.c_uint;assert fn()==version\n"
 account=pwd.getpwuid(owner['uid'])
 subprocess.run([sys.executable,'-I','-S','-c',probe],check=True,capture_output=True,timeout=30,
                user=account.pw_uid,group=account.pw_gid,extra_groups=os.getgrouplist(account.pw_name,account.pw_gid),
                env={'PATH':'/usr/bin:/bin:/usr/sbin:/sbin','HOME':account.pw_dir,'LC_ALL':'C'})
 assert all(current(record)[name]==item['after_sha256'] for name,item in libraries.items())
 record['status']='installed';write_json(receipt_path,record|{'changed':bool(changed)},0o644)
 write_json(transaction,record)
except BaseException:
 recover(record)
 finish_activity('rolled-back')
 raise
finish_activity('installed')
print(json.dumps(record|{'changed':bool(changed)}))
'''

ROOT_SCRIPT = ROOT_SCRIPT.replace("# FIXED_HELPERS", "NAMES=" + repr(NAMES) + "\nBACKUPS=" + repr(BACKUPS) + "\n" +
                                  "\n".join(inspect.getsource(function) for function in (validate, rollback_selection, netbsd_library_mappings)))


def execute(identity, lock, journal, *, output=None, recover=False):
    if identity.system != "NetBSD":
        raise ValueError("native NetBSD library installation requires NetBSD")
    if not recover and output is None:
        raise ValueError("native NetBSD library installation needs a verified output directory")
    trusted_path(NATIVE_PYTHON)
    if not os.access(NATIVE_PYTHON, os.X_OK):
        raise ValueError("administrator-controlled NetBSD Python is unavailable")
    request = {"schema": 1, "action": "recover" if recover else "install", "lock": lock,
               "source": str(Path(output).resolve()) if output is not None else None,
               "files": artifact_inventory(output) if output is not None else None}
    record = {"id": "netbsd-fuse-libraries", "owner": "root", "request": request,
              "request_sha256": hashlib.sha256(json_bytes(request)).hexdigest(), "status": "started"}
    path = Path(journal) / ("recover-netbsd-fuse.json" if recover else "install-netbsd-fuse.json")
    atomic_json(path, record)
    result = subprocess.run([identity.sudo, "-n", NATIVE_PYTHON, "-I", "-S", "-c", ROOT_SCRIPT],
                            input=json_bytes(request), capture_output=True, timeout=300)
    if result.returncode:
        record.update(status="failed", exit=result.returncode, error=result.stderr.decode(errors="replace")[-4000:])
        atomic_json(path, record)
        raise RuntimeError("native NetBSD library transaction failed: " + record["error"])
    record.update(status="ready", observed=json.loads(result.stdout))
    atomic_json(path, record)
    return record
