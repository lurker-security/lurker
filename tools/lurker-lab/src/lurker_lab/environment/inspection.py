"""Read installed package state without deploying a persistent native worker."""

from dataclasses import asdict
import hashlib
import json


REMOTE = r'''
import hashlib,json,pathlib,sys,tempfile
archive=sys.stdin.buffer.read(32*1024**2+1)
if len(archive)>32*1024**2 or hashlib.sha256(archive).hexdigest()!=sys.argv[1]:
 raise ValueError('inspection tool digest mismatch')
request=json.loads(sys.argv[2])
with tempfile.TemporaryDirectory(prefix='lurker-inspect-') as temporary:
 path=pathlib.Path(temporary)/'tools.zip';path.write_bytes(archive);sys.path.insert(0,str(path))
 import subprocess
 from lurker_lab.common.inventory import Host
 from lurker_lab.common.records import read_json,sha256_file
 from lurker_lab.common.transport.ssh import IDENTITY_PROBE,parse_identity
 from lurker_lab.environment.packages import package_adapter
 host=Host(**request['host'])
 identity=parse_identity(host,subprocess.check_output(['/bin/sh','-c',IDENTITY_PROBE]))
 if identity.record()!=request['identity']:raise ValueError('host identity changed during inspection')
 profile=request['profile']
 adapter=package_adapter(profile['manager'],identity.sudo,profile.get('package_pins',{}))
 if profile['manager']=='brew':
  from lurker_lab.environment.brew_packages import BREW,query
  rows={}
  for line in query([BREW,'list','--formula','--versions']).splitlines():
   fields=line.split()
   if fields and fields[0] in profile['packages']:
    if fields[0] in rows or len(fields)!=2:raise ValueError('ambiguous installed Homebrew kegs: '+fields[0])
    rows[fields[0]]=fields[1]
  installed={name:rows.get(name) for name in profile['packages']}
 else:installed={name:adapter.installed(name) for name in profile['packages']}
 proposals=[]
 for name,version in installed.items():
  pin=profile.get('package_pins',{}).get(name)
  if version is None or (pin is not None and version!=pin):
   proposals.append({'package':name,'action':'install' if version is None else 'reconcile-version',
                     'before':version,'requested_pin':pin})
 receipt_path=pathlib.Path(host.resolved_roots(identity.home)['result_root'])/'latest-setup.json'
 accepted=None
 if receipt_path.exists():
  receipt=read_json(receipt_path)
  accepted={'path':str(receipt_path),'sha256':sha256_file(receipt_path),'operation':receipt['operation'],
            'status':receipt['status'],'matching_identity':receipt['identity']==identity.record(),
            'matching_profile':receipt['profile_sha256']==profile['sha256']}
 result={'schema':1,'tools_sha256':sys.argv[1],'installed':installed,'proposed':proposals,
         'accepted_receipt':accepted,'scope':['native-packages','accepted-receipt']}
print(json.dumps(result,sort_keys=True))
'''


def packages(transport, interpreter, host, identity, profile, archive):
    request = {"host": asdict(host), "identity": identity.record(), "profile": profile}
    digest = hashlib.sha256(archive).hexdigest()
    result = transport.run([interpreter, "-I", "-S", "-c", REMOTE, digest, json.dumps(request)],
                           data=archive, timeout=300)
    record = json.loads(result.stdout)
    if record.get("schema") != 1 or record.get("tools_sha256") != digest:
        raise ValueError("native inspection response differs from its tool snapshot")
    if set(record["installed"]) != set(profile["packages"]):
        raise ValueError("native inspection has an incomplete package inventory")
    return record
