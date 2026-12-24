"""Actual disposable Linux loops; protected OS Python owns attachment and normal release."""

import inspect
from datetime import timedelta
import json
import os
from pathlib import Path
import platform
from types import SimpleNamespace
import unittest
import uuid

from lurker_lab.common.lock import HostLock
from lurker_lab.common.records import atomic_json
from lurker_lab.common.transport.ssh import Identity
from lurker_lab.common.commands import utc_now,utc_text
from lurker_lab.suites.linux.linux_guard import administrator_python,root_directory,save_record
from lurker_lab.suites.linux.linux_loop_identity import administrator_loop_source,storage_source_record
from lurker_lab.common.checks.native_probe import native_query
from lurker_lab.suites.storage.storage_prompt_authority import LinuxPromptAuthority
from lurker_lab.suites.storage.storage_prompts import LinuxStoragePrompts,linux_prompt_context


def loop_control_source():
    source=administrator_loop_source().rsplit('\ntry:\n raw=',1)[0]
    source+='\n'+inspect.getsource(root_directory)+'\n'+inspect.getsource(save_record)
    source+='''
import errno,fcntl,os
from pathlib import Path
try:
 raw=sys.stdin.buffer.read(16385)
 if len(raw)>16384:raise ValueError('native loop control packet exceeds its bound')
 request=load_json(raw)
 if not isinstance(request,dict) or set(request)!={'action','observation'}:raise ValueError('invalid loop control')
 observation=request['observation']
 owner=guard_owner(observation['lock'])
 journal=root_directory('/srv/build/lurker/protected/lab/loop-observer-controls/'+owner['token'])
 if request['action'] in {'attach','attach-readonly'}:
  image=observation['image'];expected=observation['expected_image']
  parent=open_mount_directory(str(Path(image).parent))
  access=os.O_RDONLY if request['action']=='attach-readonly' else os.O_RDWR
  try:source=os.open(Path(image).name,access|os.O_NONBLOCK|os.O_NOFOLLOW,dir_fd=parent)
  finally:os.close(parent)
  try:
   info=os.fstat(source)
   if (storage_source_record(info)!=expected or expected['uid']!=owner['uid']
       or expected['mode']!=0o100600 or expected['links']!=1 or expected['bytes']!=536870912):
    raise ValueError('control image is not the assigned disposable source')
   record=journal/('image-'+str(info.st_ino)+'.json')
   if record.exists():raise ValueError('control source cannot be attached twice')
   control=os.open('/dev/loop-control',os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK)
   try:
    for attempt in range(32):
     number=fcntl.ioctl(control,0x4c82)  # LOOP_CTL_GET_FREE.
     loop='/dev/loop'+str(number)
     descriptor=os.open(loop,os.O_RDWR|os.O_NONBLOCK|os.O_NOFOLLOW)
     try:
      try:fcntl.ioctl(descriptor,0x4c00,source)  # LOOP_SET_FD, persistent test attachment.
      except OSError as error:
       if error.errno==errno.EBUSY:continue
       raise
      attached=observation|{'loop':loop}
      save_record(record,{'state':'attached','observation':attached})
      result=observe_linux_loop(attached)
      save_record(journal/('admitted-'+str(info.st_ino)+'.json'),result)
      break
     finally:os.close(descriptor)
    else:raise ValueError('native loop allocator stayed busy')
   finally:os.close(control)
  finally:os.close(source)
 elif request['action']=='release':
  record=journal/('image-'+str(observation['expected_image']['inode'])+'.json')
  original=load_json(root_path(record).read_bytes())
  if original!={'state':'attached','observation':observation}:raise ValueError('foreign original loop record')
  before=observe_linux_loop(observation)
  descriptor=os.open(observation['loop'],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
  try:
   if os.fstat(descriptor).st_rdev!=before['block_device']:raise ValueError('original loop node changed')
   fcntl.ioctl(descriptor,0x4c01)  # LOOP_CLR_FD: ordinary release, no forced operation.
   try:fcntl.ioctl(descriptor,0x4c05,bytearray(232),True)
   except OSError as error:
    if error.errno!=errno.ENXIO:raise
   else:raise ValueError('original loop remains attached')
  finally:os.close(descriptor)
  guard_owner(observation['lock'])
  result={'schema':1,'state':'released','loop':observation['loop'],'source':before['source']}
  save_record(journal/('released-'+str(before['source']['inode'])+'.json'),result)
 else:raise ValueError('unknown native loop control action')
 print(json.dumps(result,sort_keys=True,allow_nan=False))
except BaseException as error:
 print(json.dumps({'schema':1,'state':'retained','error_type':type(error).__name__},sort_keys=True))
 raise SystemExit(1)
'''
    compile(source,'<native-loop-control>','exec')
    return source


@unittest.skipUnless(platform.system()=='Linux' and os.environ.get('LURKER_LAB_ISOLATION_HOST'),
                     'an assigned native Linux VM is required')
class NativeLinuxLoopIdentityControls(unittest.TestCase):
    def test_kernel_backing_identity_refuses_foreign_sources_and_releases_only_original_loops(self):
        identity=Identity(**json.loads(Path(os.environ['LURKER_LAB_ISOLATION_HOST']).read_bytes()))
        self.assertEqual(identity.system,'Linux');self.assertEqual(identity.uid,os.getuid())
        operation='loop-identity-control-'+uuid.uuid4().hex
        journal=Path.cwd()/operation;journal.mkdir(mode=0o700)
        counter,uncertain=0,False
        def command(argv):
            nonlocal counter,uncertain
            counter+=1
            try:result=native_query(journal,'control-'+str(counter),argv,timeout=30,limit=1024*1024)
            except BaseException:
                uncertain=True
                raise
            return SimpleNamespace(returncode=result['exit'],stdout=Path(result['stdout']['path']).read_bytes(),
                                   stderr=Path(result['stderr']['path']).read_bytes())
        class Transport:
            def run(self,argv):
                result=command(argv)
                if result.returncode:raise RuntimeError('native loop control lock failed')
                return result
        lock=HostLock(Transport(),identity,uuid.uuid4().hex,operation);owner=lock.acquire()
        atomic_json(journal/'owner.json',owner)
        observations=[];attached=[];released=[];images=[];authorities=[]
        def query(source,value):
            request=journal/('request-'+str(counter+1)+'.json');atomic_json(request,value)
            shell='request=$1; shift; exec "$@" < "$request"'
            result=command(['/bin/sh','-c',shell,'native-loop-read',str(request),identity.sudo,'-n',
                            administrator_python(),'-I','-S','-B','-c',source])
            self.assertEqual(result.stderr,b'')
            return result.returncode,json.loads(result.stdout)
        try:
            for name in ('original','foreign','readonly'):
                image=journal/(name+'.img');images.append(image)
                descriptor=os.open(image,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
                os.ftruncate(descriptor,536870912);os.close(descriptor)
                request={'schema':1,'lock':owner,'image':str(image.resolve()),
                         'expected_image':storage_source_record(image.stat()),'loop':'/dev/loop0'}
                uncertain=True
                code,value=query(loop_control_source(),{'action':'attach-readonly' if name=='readonly' else 'attach','observation':request})
                if code:
                    uncertain=True
                    self.fail('native loop attachment did not supply owned admission')
                request=request|{'loop':value['loop']};attached.append(request)
                uncertain=False
                self.assertEqual(value['source'],request['expected_image']);self.assertEqual(value['readonly'],name=='readonly')
            original,foreign,readonly=attached
            context=linux_prompt_context(identity.host_id,'open-write',original['image'],str(journal.resolve()/'mount'),
                                         owner,original['expected_image'])
            authority=LinuxPromptAuthority(context,journal.resolve(),utc_text(utc_now()+timedelta(seconds=30)))
            authorities.append(authority)
            proof=authority(original['loop']);self.assertEqual(proof['source'],original['expected_image'])
            self.assertFalse(proof['autoclear']);self.assertEqual(authority.active(),[])
            atomic_json(journal/'prompt-authority.json',proof)
            # A persistent test loop is a valid read-only observation, but it
            # cannot impersonate the product's required live autoclear lease.
            matcher=LinuxStoragePrompts(context,os.getpid(),authority)
            self.assertEqual(matcher.match(('Enter passphrase for '+original['loop']+': ').encode(),0),
                             'storage-prompt-source-mismatch')
            for variant,request in (
                    ('original',original),('readonly',readonly),('foreign-loop',original|{'loop':foreign['loop']}),
                    ('foreign-inode',original|{'expected_image':original['expected_image']|{'inode':foreign['expected_image']['inode']}}),
                    ('foreign-owner',original|{'lock':owner|{'token':uuid.uuid4().hex}}),
                    ('partition-alias',original|{'loop':original['loop']+'p1'}),
                    ('source-symlink',original|{'image':str(journal/'alias.img')})):
                if variant=='source-symlink':(journal/'alias.img').symlink_to(images[0])
                code,value=query(administrator_loop_source(),request)
                if variant in {'original','readonly'}:
                    self.assertEqual(code,0,value);self.assertEqual(value['source'],request['expected_image'])
                    self.assertEqual((value['offset'],value['size_limit'],value['bytes']),(0,0,536870912))
                    self.assertEqual(value['readonly'],variant=='readonly')
                else:self.assertEqual((code,value['state']),(1,'refused'),variant)
                observations.append({'variant':variant,'exit':code,'observation':value})
                atomic_json(journal/'observations.json',observations)
        finally:
            if any(authority.active() for authority in authorities):uncertain=True
            if not uncertain:
                for original in reversed(attached):
                    code,value=query(loop_control_source(),{'action':'release','observation':original})
                    if code or value.get('state')!='released':
                        uncertain=True
                        break
                    released.append(value);atomic_json(journal/'released.json',released)
            if not uncertain and len(released)==len(attached):
                for image in images:image.unlink()
                if (journal/'alias.img').is_symlink():(journal/'alias.img').unlink()
                lock.release();self.assertIsNone(lock.inspect())
            atomic_json(journal/('completion.json' if not uncertain else 'retained.json'),
                        {'schema':1,'state':'clean' if not uncertain else 'retained',
                         'observations':observations,'attached':attached,'released':released})
        self.assertFalse(uncertain,'original loop ownership or release requires reconciliation')
        self.assertEqual(len(observations),7);self.assertEqual(len(released),3)
