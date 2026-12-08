"""Real native LUKS2/Btrfs persistence controls; no installed-product qualification."""

from datetime import timedelta
import json
import os
from pathlib import Path
import platform
import secrets
import shutil
import sys
from types import SimpleNamespace
import unittest
import uuid

from lurker_lab.common.lock import HostLock
from lurker_lab.common.records import atomic_json
from lurker_lab.common.source import package_tools
from lurker_lab.common.ssh import Identity
from lurker_lab.suites.commands import utc_now,utc_text
from lurker_lab.suites.encrypted_control import administrator_encrypted_control_source,administrator_encrypted_inspect_source
from lurker_lab.suites.linux_guard import administrator_python
from lurker_lab.suites.linux_storage_identity import administrator_storage_source
from lurker_lab.suites.mounted_identity import MountGuard
from lurker_lab.suites.mounted_namespace import NAMESPACE_ACTIONS,run_namespace_phase
from lurker_lab.suites.mounted_payload import payload_actions,run_payload_phase
from lurker_lab.suites.native_probe import native_query
from lurker_lab.suites.payload_inputs import load_payload_inputs
from lurker_lab.suites.private_json import execute_private_json


@unittest.skipUnless(platform.system()=='Linux' and os.environ.get('LURKER_LAB_ISOLATION_HOST')
                     and os.environ.get('LURKER_LAB_STORAGE_INPUTS'),'an assigned Linux VM and all pinned public inputs are required')
class NativeLinuxEncryptedStorageControls(unittest.TestCase):
    def test_native_encrypted_chain_and_all_mounted_actions_survive_two_normal_reopens(self):
        identity=Identity(**json.loads(Path(os.environ['LURKER_LAB_ISOLATION_HOST']).read_bytes()))
        self.assertEqual((identity.system,identity.uid),('Linux',os.getuid()))
        inputs=load_payload_inputs(os.environ['LURKER_LAB_STORAGE_INPUTS'])
        operation='encrypted-storage-control-'+uuid.uuid4().hex
        journal=Path.cwd()/operation;journal.mkdir(mode=0o700)
        archive=journal/'tools.zip';packaged=package_tools(archive)
        counter=0;uncertain=False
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
                if result.returncode:raise RuntimeError('native encrypted control lock failed')
                return result
        compiler=shutil.which('cc');self.assertIsNotNone(compiler)
        header=journal/'abi.c';header.write_text('''#include <sys/ioctl.h>
#include <linux/btrfs.h>
#include <linux/dm-ioctl.h>
#include <stddef.h>
#include <stdio.h>
int main(void){printf("%lx %lx %zu %zu %zu\\n",(unsigned long)BTRFS_IOC_FS_INFO,(unsigned long)BTRFS_IOC_DEV_INFO,sizeof(struct btrfs_ioctl_fs_info_args),sizeof(struct btrfs_ioctl_dev_info_args),offsetof(struct btrfs_ioctl_dev_info_args,path));printf("%lx %zu %zu %zu %zu %zu\\n",(unsigned long)DM_TABLE_STATUS,sizeof(struct dm_ioctl),sizeof(struct dm_target_spec),offsetof(struct dm_ioctl,name),offsetof(struct dm_ioctl,uuid),offsetof(struct dm_target_spec,target_type));return 0;}
''')
        compiled=command([compiler,'-Wall','-Wextra','-Werror',str(header),'-o',str(journal/'abi')])
        self.assertEqual((compiled.returncode,compiled.stderr),(0,b''))
        abi=command([str(journal/'abi')]);self.assertEqual(abi.stdout.strip(),
                   b'8400941f d000941e 1024 4096 3072\nc138fd0c 312 40 48 176 24')
        lock=HostLock(Transport(),identity,uuid.uuid4().hex,operation);owner=lock.acquire();atomic_json(journal/'owner.json',owner)
        secret=secrets.token_urlsafe(32).encode('ascii');sequence=0;facts=[];inspected=None
        def query(source,request):
            packet=journal/('request-'+str(counter+1)+'.json');atomic_json(packet,request)
            result=command(['/bin/sh','-c','request=$1; shift; exec "$@" < "$request"','native-storage-read',str(packet),
                            identity.sudo,'-n',administrator_python(),'-I','-S','-B','-c',source])
            self.assertEqual(result.stderr,b'')
            return result.returncode,json.loads(result.stdout)
        def inspect_control():
            nonlocal inspected
            code,value=query(administrator_encrypted_inspect_source(),{'schema':1,'lock':owner})
            self.assertEqual(code,0,value);inspected=value;return value
        def control(action,retire=False):
            nonlocal sequence,uncertain
            sequence+=1;request={'schema':1,'action':action,'lock':owner}
            request.update({'retire':retire} if action=='unmount' else {'passphrase':secret.decode('ascii')})
            uncertain=True
            result=execute_private_json([identity.sudo,'-n',administrator_python(),'-I','-S','-B','-c',administrator_encrypted_control_source()],
                      journal,{'HOME':str(journal),'PATH':'/usr/sbin:/usr/bin:/sbin:/bin'},journal/('private-'+str(sequence)),600,
                      utc_text(utc_now()+timedelta(minutes=20)),request=request,python=sys.executable,
                      tools_archive=archive,tools_sha256=packaged['sha256'])
            facts.append(result);atomic_json(journal/'commands.json',facts)
            self.assertEqual((result['status'],result['retained'],result['protocol_valid'],result['exit']),('completed',False,True,0))
            self.assertEqual((result['response']['ok'],result['response']['error_absent'],result['response']['credential_exposed']),(True,True,False))
            uncertain=False
            return inspect_control()
        phases=[];original_profile=None
        try:
            opened=control('create');original=opened['claim'];self.assertEqual(opened['state'],'open')
            for phase in ('write','append','verify'):
                if phase!='write':opened=control('mount')
                self.assertEqual(opened['claim']['source'],original['source'])
                self.assertEqual(opened['claim']['filesystem_uuid'],original['filesystem_uuid'])
                self.assertEqual(opened['claim']['header'],original['header'])
                request=opened['observation']['request'];code,chain=query(administrator_storage_source(),request)
                self.assertEqual(code,0,chain);self.assertEqual(chain['source'],original['source'])
                self.assertEqual(chain['btrfs']['filesystem_uuid'],original['filesystem_uuid'])
                profile=chain['profile']
                self.assertEqual((profile['cipher'],profile['key_bits'],profile['kdf']),('aes-xts-plain64',512,'argon2id'))
                self.assertEqual((profile['metadata_copies'],profile['metadata_checksums_valid']),(2,True))
                self.assertEqual(profile['payload_bytes'],chain['mapper']['bytes'])
                self.assertEqual(chain['mapper']['target']['target'],'crypt')
                self.assertTrue(chain['mapper']['target']['status_payload_empty'])
                self.assertEqual(chain['mapper']['target']['length_sectors']*512,profile['payload_bytes'])
                self.assertFalse(profile['invocation_policy_proven'])
                if original_profile is None:original_profile=profile
                else:self.assertEqual(profile,original_profile)
                if phase=='write':
                    for change in ({'lock':owner|{'token':uuid.uuid4().hex}},
                                   {'expected_image':original['source']|{'inode':original['source']['inode']+1}},
                                   {'loop':'/dev/loop999999'}, {'mountpoint':str(journal.resolve())}):
                        code,value=query(administrator_storage_source(),request|change)
                        self.assertEqual((code,value['state']),(1,'refused'))
                with MountGuard(request['mountpoint'],request['expected_mount'],identity.uid) as guard:
                    receipt=run_payload_phase(guard,inputs,phase,journal/('payload-'+phase))
                    self.assertEqual(receipt['status'],'PASS')
                    self.assertEqual(tuple(entry['id'] for entry in receipt['actions']),payload_actions(phase))
                    self.assertTrue(all(entry['status']=='PASS' for entry in receipt['actions']))
                    namespace=None
                    if phase=='write':
                        namespace=run_namespace_phase(guard,inputs,'write',journal/'namespace')
                        self.assertEqual(tuple(entry['id'] for entry in namespace['actions']),NAMESPACE_ACTIONS)
                        self.assertTrue(all(entry['status']=='PASS' for entry in namespace['actions']))
                code,after_payload=query(administrator_storage_source(),request)
                self.assertEqual(code,0,after_payload);self.assertEqual(after_payload['profile'],original_profile)
                closed=control('unmount');self.assertEqual(closed['state'],'closed')
                phases.append({'phase':phase,'chain':chain,'after_payload':after_payload,'payload':receipt,'namespace':namespace})
                atomic_json(journal/'phases.json',phases)
            retired=control('unmount',retire=True);self.assertEqual(retired['state'],'retired')
            self.assertFalse(Path(original['image']).exists());self.assertFalse(Path(original['mountpoint']).exists())
            for path in journal.rglob('*'):
                if path.is_file():self.assertNotIn(secret,path.read_bytes(),str(path))
        finally:
            if not uncertain:
                current=inspect_control()
                if current['state'] in {'open','mounted','closed'}:current=control('unmount',retire=True)
                if current['state']=='retired':
                    lock.release();self.assertIsNone(lock.inspect())
                else:uncertain=True
            atomic_json(journal/('retained.json' if uncertain else 'completion.json'),
                        {'schema':1,'scope':'native-encrypted-control','state':'retained' if uncertain else 'clean',
                         'lock':owner,'phases':len(phases),'mounted_actions':sum(len(p['payload']['actions'])+(len(p['namespace']['actions']) if p['namespace'] else 0) for p in phases)})
        self.assertFalse(uncertain);self.assertEqual(len(phases),3)
