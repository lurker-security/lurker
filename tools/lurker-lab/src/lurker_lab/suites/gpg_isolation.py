"""Select native GnuPG without automatic services or access to operator homes."""

import os
from pathlib import Path
import stat

from lurker_lab.common.records import atomic_bytes, read_json, sha256_file
from .schema import slug


WRAPPER = r'''import hashlib,json,os,pathlib,stat,sys,tempfile
tool,expected,roots,events,default_home=CONFIG
arguments=sys.argv[1:]
home=pathlib.Path(default_home)
def private_root(path,resolved_home):
 root=pathlib.Path(path)
 info=root.lstat()
 return (root.is_absolute() and stat.S_ISDIR(info.st_mode) and info.st_uid==os.getuid()
         and stat.S_IMODE(info.st_mode)==0o700 and resolved_home.is_relative_to(root.resolve(strict=True)))

for index,value in enumerate(arguments):
 if value=='--':break
 if value=='--homedir':home=pathlib.Path(arguments[index+1])
 elif value.startswith('--homedir='):home=pathlib.Path(value.split('=',1)[1])
try:
 info=home.lstat()
 resolved=home.resolve(strict=True)
 # GnuPG may receive a product-created directory whose mode follows the
 # login umask. An owned 0700 fixture root limits access to that directory.
 confined=(home.is_absolute() and stat.S_ISDIR(info.st_mode) and info.st_uid==os.getuid()
           and (info.st_mode & 0o022)==0 and any(private_root(root,resolved) for root in roots))
 with open(tool,'rb') as incoming:actual=hashlib.file_digest(incoming,'sha256').hexdigest()
except OSError:
 confined=False;actual=None
record={'schema':1,'pid':os.getpid(),'tool_matches':actual==expected,'home_confined':confined,'autostart_disabled':True}
descriptor,name=tempfile.mkstemp(prefix='invocation-',dir=events)
with os.fdopen(descriptor,'w') as output:json.dump(record,output,sort_keys=True)
if os.geteuid()==0 or not confined or actual!=expected:raise SystemExit(126)
os.execv(tool,[tool,'--no-autostart','--homedir',default_home,*arguments])
'''


class GnuPGIsolation:
    def __init__(self, case, inputs, environment, *, label='gpg'):
        self.gpg = inputs.tools['gpg']
        self.sha256 = sha256_file(self.gpg)
        label = slug(label)
        self.events, self.bin = case.work / (label + '-invocations'), case.work / (label + '-tools')
        self.events.mkdir(mode=0o700)
        self.bin.mkdir(mode=0o700)
        self.home = Path(environment['HOME']) / 'keyring'
        self.home.mkdir(mode=0o700)
        config = (self.gpg, self.sha256, [environment['HOME'], environment['TMPDIR']], str(self.events), str(self.home))
        script = ('#!' + inputs.tools['python'] + '\n' + WRAPPER.replace('CONFIG', repr(config))).encode()
        for name in ('gpg', 'gpg2'):
            atomic_bytes(self.bin / name, script)
            (self.bin / name).chmod(0o700)
        self.environment = environment | {'PATH': str(self.bin) + os.pathsep + environment.get('PATH', '/usr/bin:/bin')}

    def observation(self):
        records = []
        valid = True
        for path in self.events.iterdir():
            try:
                info = path.lstat()
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid() or info.st_size > 2048:
                    raise ValueError('unsafe GnuPG invocation proof')
                value = read_json(path)
                if (set(value) != {'schema', 'pid', 'tool_matches', 'home_confined', 'autostart_disabled'}
                        or type(value['schema']) is not int or value['schema'] != 1
                        or type(value['pid']) is not int or value['pid'] < 1
                        or any(type(value[name]) is not bool for name in ('tool_matches', 'home_confined', 'autostart_disabled'))):
                    raise ValueError('invalid GnuPG invocation proof')
                records.append(value)
            except (OSError, ValueError, KeyError, TypeError):
                valid = False
        return {'tool': self.gpg, 'sha256': self.sha256, 'valid': valid, 'invocations': len(records),
                'all_confined': bool(records) and all(item['home_confined'] for item in records),
                'all_match': bool(records) and all(item['tool_matches'] for item in records),
                'autostart_disabled': bool(records) and all(item['autostart_disabled'] for item in records)}
