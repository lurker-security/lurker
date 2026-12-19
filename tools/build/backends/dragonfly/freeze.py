#!/usr/bin/env python3
"""Native, unprivileged pinned-source/ABI freeze. No mount/device adoption."""
import argparse,hashlib,json,os,pathlib,platform,shutil,subprocess,tarfile,time,zipfile
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[3] / "common/src"))
from lurker_lab.common.dragonfly_recipe import FOLDERS, GO_MINIMUM, go_tool, SOURCES, native_go

ENGINE = FOLDERS["gocryptfs"]["revision"]
FUSE = FOLDERS["go_fuse"]["revision"]
VERSION = FOLDERS["go_fuse"]["version"]
ARCHIVE = SOURCES["gocryptfs_archive_sha256"]


def digest(p):return hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()


def wire_header(base, expected, native_include=pathlib.Path('/usr/include')):
 rel=pathlib.Path('vfs/fuse/fuse_abi.h')
 installed=native_include/rel
 header=installed if installed.is_file() else base/'base-source/sys'/rel
 if header != installed and digest(header)!=expected:
  raise RuntimeError('DragonFly stock wire header differs from the pinned input')
 return header, header==installed


def durable(path,data):
 path=pathlib.Path(path);data=data.encode() if isinstance(data,str) else data
 with path.open('xb') as f:f.write(data);f.flush();os.fsync(f.fileno())
 syncdir(path.parent)
def syncdir(path):
 fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
 try:os.fsync(fd)
 finally:os.close(fd)
def sync_tree(root):
 for path in sorted(root.rglob('*')):
  if path.is_file():
   fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
   try:os.fsync(fd)
   finally:os.close(fd)
 for path in sorted((p for p in root.rglob('*') if p.is_dir()),key=lambda p:len(p.parts),reverse=True):syncdir(path)
 syncdir(root)
def main():
 p=argparse.ArgumentParser();p.add_argument('--base',type=pathlib.Path,required=True);p.add_argument('--workspace',type=pathlib.Path,required=True);p.add_argument('--evidence',type=pathlib.Path,required=True);a=p.parse_args()
 assert platform.system()=='DragonFly' and os.getuid()==os.geteuid() and os.getuid()!=0
 assert not a.workspace.exists() and not a.evidence.exists()
 resources={str(p):{'device':os.stat(p).st_dev,'free_bytes':shutil.disk_usage(p).free} for p in [pathlib.Path('/'),a.workspace.parent,a.evidence.parent,pathlib.Path('/tmp'),a.base/'go-native-cache/build',a.base/'go-native-cache/mod']}
 assert resources[str(a.workspace.parent)]['free_bytes']>768*1024**2 and resources['/']['free_bytes']>768*1024**2 and resources[str(a.evidence.parent)]['free_bytes']>768*1024**2
 assert resources['/tmp']['free_bytes']>64*1024**2
 a.workspace.mkdir();a.evidence.mkdir();r={'status':'freezing','pid':os.getpid(),'uid':os.getuid(),'started':time.time(),'workspace':str(a.workspace),'scope':'native userspace source/ABI only; no LKL, mount, FUSE FD adoption or product admission','engine_pin':ENGINE,'go_fuse_pin':FUSE,'commands':[],'inputs':[],'budget':{'new_bytes':256*1024**2,'work_reserve_bytes':512*1024**2,'root_reserve_bytes':768*1024**2}}
 r['resource_preflight']=resources
 source=pathlib.Path(__file__).resolve().parents[4]/'lurker/native/folder/gocryptfs/dragonfly/abi-probe.c'
 for p in [pathlib.Path(__file__),source]:durable(a.evidence/p.name,p.read_bytes())
 temp=a.workspace/'tmp';temp.mkdir();syncdir(a.workspace)
 env=os.environ|{'TMPDIR':str(temp),'GOMAXPROCS':'1','GOTOOLCHAIN':'local','GOTELEMETRY':'off','GOENV':'off','GOPROXY':'off','GOSUMDB':'off','CGO_ENABLED':'0','PYTHONDONTWRITEBYTECODE':'1'}
 def run(argv):
  z=subprocess.run(list(map(str,argv)),capture_output=True,text=True,timeout=45,env=env);r['commands'].append({'argv':list(map(str,argv)),'exit':z.returncode,'stdout':z.stdout,'stderr':z.stderr});assert z.returncode==0,z.stderr;return z.stdout
 try:
  archive=a.base/'gocryptfs-pinned-source.tar';assert digest(archive)==ARCHIVE
  mod=a.base/'go-native-cache/mod';zpath=mod/'cache/download/github.com/hanwen/go-fuse/v2/@v'/(VERSION+'.zip');h1=zpath.with_suffix('.ziphash').read_text().strip();assert digest(zpath)==SOURCES["go_fuse_module_sha256"]
  engine=a.workspace/'engine';engine.mkdir()
  with tarfile.open(archive) as t:
   for m in t:
    if not m.isfile():continue
    rel=pathlib.PurePosixPath(m.name);assert not rel.is_absolute() and '..' not in rel.parts
    out=engine/rel;out.parent.mkdir(parents=True,exist_ok=True);durable(out,t.extractfile(m).read())
  assert ('github.com/hanwen/go-fuse/v2 '+VERSION+' '+h1) in (engine/'go.sum').read_text()
  fuse=a.workspace/'go-fuse';fuse.mkdir();prefix='github.com/hanwen/go-fuse/v2@'+VERSION+'/'
  with zipfile.ZipFile(zpath) as z:
   for m in z.infolist():
    if m.is_dir():continue
    assert m.filename.startswith(prefix);rel=pathlib.PurePosixPath(m.filename[len(prefix):]);assert not rel.is_absolute() and '..' not in rel.parts
    out=fuse/rel;out.parent.mkdir(parents=True,exist_ok=True);durable(out,z.read(m))
  for name,directory in [('engine',engine),('go-fuse',fuse)]:
   rows=[{'path':str(f.relative_to(directory)),'sha256':digest(f)} for f in sorted(directory.rglob('*')) if f.is_file()]
   durable(a.evidence/(name+'-original-files.json'),json.dumps(rows,indent=2)+'\n');sync_tree(directory)
  original_mod=(engine/'go.mod').read_text();durable(a.workspace/'engine.mod',original_mod+'\nreplace github.com/hanwen/go-fuse/v2 => '+str(fuse)+'\n');durable(a.workspace/'engine.sum',(engine/'go.sum').read_bytes())
  go=go_tool()
  r['go_version']=run([go,'version']).strip()
  if not native_go(r['go_version']):
   raise RuntimeError(f'Select native Go {GO_MINIMUM} or newer')
  r['compiler']=run(['cc','--version'])
  recipe=SOURCES
  wire,installed=wire_header(a.base,recipe['stock_wire_header_sha256'])
  headers=[pathlib.Path(x) for x in ['/usr/include/sys/dirent.h','/usr/include/sys/stat.h','/usr/include/sys/mount.h','/usr/include/sys/fcntl.h','/usr/include/sys/syscall.h','/usr/include/sys/syslimits.h']]+[wire]
  snapshots=a.evidence/'headers';snapshots.mkdir()
  for f in headers:durable(snapshots/f.name,f.read_bytes())
  for f in [pathlib.Path(go),pathlib.Path(shutil.which('cc')),pathlib.Path(__file__),source,archive,zpath,zpath.with_suffix('.ziphash'),engine/'go.mod',engine/'go.sum',fuse/'go.mod',*headers]:r['inputs'].append({'path':str(f),'sha256':digest(f)})
  r['go_fuse_go_sum_h1']=h1;r['wire_header_sha256']=digest(wire)
  r['stock_wire_source']=str(wire) if installed else recipe['stock_wire_header_revision']+'/'+recipe['stock_wire_header'];r['wire_header_is_installed']=installed
  binary=a.workspace/'abi-probe';run(['cc','-Wall','-Wextra','-Werror','-I'+str(wire.parents[2]),source,'-o',binary]);abi=json.loads(run([binary]));assert abi['sizeof.struct fuse_init_out']==64 and abi['FUSE_KERNEL_VERSION']==7 and abi['FUSE_KERNEL_MINOR_VERSION']==28
  durable(a.evidence/'native-abi.json',json.dumps(abi,indent=2)+'\n');sync_tree(a.workspace);r['probe_source_sha256']=digest(source);r['probe_binary_sha256']=digest(binary);r['status']='frozen-native-ABI-passed-no-transport'
 except Exception as x:r.update(status='failed',error=str(x))
 r['finished']=time.time();r['durability']='Every created source/manifest/probe file and directories fsynced before terminal output';durable(a.evidence/'inputs.json',json.dumps(r,indent=2)+'\n');syncdir(a.evidence.parent);syncdir(a.workspace.parent);print(json.dumps({'status':r['status'],'evidence':str(a.evidence),'workspace':str(a.workspace),'error':r.get('error')}));return r['status']=='failed'
if __name__=='__main__':raise SystemExit(main())
