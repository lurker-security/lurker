"""Recover an interrupted legacy NetBSD library transaction from protected backups."""

import hashlib
import inspect
import json
import os
from pathlib import Path
import subprocess

from lurker_lab.common.records import atomic_json, json_bytes
from .native_processes import netbsd_library_mappings
from .netbsd import NATIVE_PYTHON
from .netbsd_library_transaction import BACKUPS, NAMES, rollback_selection, validate
from .protected_install import trusted_path


ROOT_SCRIPT = r'''
import hashlib,json,os,platform,re,shutil,stat,subprocess,sys,tempfile
from pathlib import Path,PurePosixPath
# FIXED_HELPERS
assert os.getuid()==0 and platform.system()=='NetBSD'
os.environ['LC_ALL']='C'
data=json.loads(sys.stdin.buffer.read(2*1024**2))
assert set(data)=={'schema','action','lock'} and data['schema']==1
assert data['action']=='recover'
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
trusted('/srv/build/lurker/protected/lab/active')
owner=json.loads(Path('/srv/build/lurker/protected/lab/active/owner.json').read_text())
assert owner==data['lock'] and owner['uid']>0
assert Path('/srv/build/lurker/protected/lab/active/token').read_text().strip()==owner['token']
transaction=directory('/srv/build/lurker/protected/lab/library-transactions',0o700)/'netbsd-fuse.json'
receipt_path=Path('/srv/build/lurker/protected/lab/netbsd-fuse-installation.json')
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
result=recover(pending) if unfinished else {'status':'ready','changed':False,'transaction':str(transaction)}
finish_activity('recovered')
print(json.dumps(result))
'''

ROOT_SCRIPT = ROOT_SCRIPT.replace("# FIXED_HELPERS", "NAMES=" + repr(NAMES) + "\nBACKUPS=" + repr(BACKUPS) + "\n" +
                                  "\n".join(inspect.getsource(function) for function in (validate, rollback_selection, netbsd_library_mappings)))


def execute(identity, lock, journal):
    if identity.system != "NetBSD":
        raise ValueError("native NetBSD library recovery requires NetBSD")
    trusted_path(NATIVE_PYTHON)
    if not os.access(NATIVE_PYTHON, os.X_OK):
        raise ValueError("administrator-controlled NetBSD Python is unavailable")
    request = {"schema": 1, "action": "recover", "lock": lock}
    record = {"id": "netbsd-fuse-libraries", "owner": "root", "request": request,
              "request_sha256": hashlib.sha256(json_bytes(request)).hexdigest(), "status": "started"}
    path = Path(journal) / "recover-netbsd-fuse.json"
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
