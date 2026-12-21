"""Pin the selected OpenSSL executable and the independent CMS reference library."""

import os
from pathlib import Path
import stat

from lurker_lab.common.records import atomic_bytes, read_json, sha256_file
from lurker_lab.suites.schema import digest


PROXY = r'''import hashlib,json,os,sys,tempfile
tool,tool_sha,library,library_sha,events=CONFIG
def matches(path,expected):
 try:
  with open(path,'rb') as incoming:return hashlib.file_digest(incoming,'sha256').hexdigest()==expected
 except OSError:return False
args=sys.argv[1:]
query='version' if args==['version'] else 'modules-directory' if args==['info','-modulesdir'] else 'other'
if (len(args) in (11,13) and args[:3]==['cms','-binary','-in'] and args[4]=='-out'
    and args[6:10]==['-decrypt','-inform','DER','-inkey']
    and all(os.path.isabs(args[index]) for index in (3,5,10))):
 if len(args)==11:query='private-key-decrypt'
 elif args[11]=='-recip' and os.path.isabs(args[12]):query='certificate-decrypt'
record={'schema':1,'pid':os.getpid(),'tool_matches':matches(tool,tool_sha),'library_matches':matches(library,library_sha),'query':query}
fd,path=tempfile.mkstemp(prefix='query-',dir=events)
with os.fdopen(fd,'w') as output:json.dump(record,output,sort_keys=True)
if os.geteuid()==0 or not record['tool_matches'] or not record['library_matches']:raise SystemExit(126)
os.execv(tool,[tool,*args])
'''


def select_provider(inputs):
    provider = (inputs.native_providers or {}).get('file.cms-shared')
    if not isinstance(provider, dict) or not isinstance(provider.get('library'), dict) or not inputs.tools.get('openssl'):
        return None
    try:
        executable = Path(inputs.tools['openssl']).resolve(strict=True)
        if executable != Path(provider['executable']).resolve(strict=True) or not executable.is_file() or not os.access(executable, os.X_OK):
            return None
        library = {name: provider['library'][name] for name in ('path', 'sha256', 'version')}
        path = Path(library['path'])
        if (not path.is_absolute() or path.resolve(strict=True) != path or not path.is_file()
                or sha256_file(path) != digest(library['sha256']) or not isinstance(library['version'], str)
                or not library['version'] or len(library['version']) > 64):
            return None
        return {'executable': str(executable), 'sha256': sha256_file(executable), 'library': library}
    except (OSError, ValueError, KeyError, TypeError):
        return None


def verified_selection(case, inputs, environment, selected):
    """Check the public version before any private fixture command can run."""
    version = case.operation('cms-provider-version', [selected['executable'], 'version'], case.work, environment, timeout_seconds=10)
    fields = Path(version['log']).read_text().split() if version['status'] == 'completed' and version['exit'] == 0 else []
    matches = (fields[:2] == ['OpenSSL', selected['library']['version']]
               and sha256_file(selected['executable']) == selected['sha256']
               and sha256_file(selected['library']['path']) == selected['library']['sha256'])
    if not matches and not case.retained:
        case.block('setup', {'capability': 'file.cms-shared', 'native_executable_version_matches': False})
    case.add_evidence('cms-provider', selected)
    case.check('cms-provider-match', matches, failure_reason='timeout' if case.retained else 'assertion')
    return CMSSelection(case, inputs, environment, selected)


class CMSSelection:
    def __init__(self, case, inputs, environment, selected):
        self.selected = selected
        self.events, self.bin = case.work / 'cms-invocations', case.work / 'cms-tools'
        self.events.mkdir(mode=0o700)
        self.bin.mkdir(mode=0o700)
        config = (selected['executable'], selected['sha256'], selected['library']['path'], selected['library']['sha256'], str(self.events))
        script = ('#!' + inputs.tools['python'] + '\n' + PROXY.replace('CONFIG', repr(config))).encode()
        atomic_bytes(self.bin / 'openssl', script)
        (self.bin / 'openssl').chmod(0o700)
        self.environment = environment | {'PATH': str(self.bin) + os.pathsep + environment.get('PATH', '/usr/bin:/bin')}

    def observation(self):
        counts = {'version': 0, 'modules-directory': 0, 'certificate-decrypt': 0, 'private-key-decrypt': 0, 'other': 0}
        valid, matches = True, True
        for path in self.events.iterdir():
            try:
                info = path.lstat()
                if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1 or info.st_size > 2048:
                    raise ValueError('unsafe native CMS invocation observation')
                record = read_json(path)
                if (set(record) != {'schema', 'pid', 'tool_matches', 'library_matches', 'query'}
                        or type(record['schema']) is not int or record['schema'] != 1
                        or type(record['pid']) is not int or record['pid'] < 1 or record['query'] not in counts
                        or any(type(record[name]) is not bool for name in ('tool_matches', 'library_matches'))):
                    raise ValueError('invalid native CMS invocation observation')
                counts[record['query']] += 1
                matches = matches and record['tool_matches'] and record['library_matches']
            except (OSError, ValueError, KeyError, TypeError):
                valid = False
        return {'schema': 1, 'valid': valid, 'invocations': sum(counts.values()), 'queries': counts,
                'all_match': sum(counts.values()) > 0 and matches, 'executable': self.selected,
                'library_identity_scope': 'reference-library-and-selected-executable; product-mapping-not-observed'}
