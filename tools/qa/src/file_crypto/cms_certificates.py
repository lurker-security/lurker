"""Private native CMS recipient fixtures and executable-bound file operations."""

from lurker_lab.common.records import sha256_file
from .age_passphrase import file_observation, terminal_check


BOUND_OPENSSL = '''import hashlib,os,sys
tool,tool_sha,library,library_sha=sys.argv[1:5]
def matches(path,expected):
 try:
  with open(path,'rb') as incoming:return hashlib.file_digest(incoming,'sha256').hexdigest()==expected
 except OSError:return False
if os.geteuid()==0 or not matches(tool,tool_sha) or not matches(library,library_sha):raise SystemExit(126)
os.umask(0o077)
os.environ['OPENSSL_CONF']='/dev/null'
for name in ('OPENSSL_MODULES','LD_PRELOAD','LD_LIBRARY_PATH','DYLD_LIBRARY_PATH'):os.environ.pop(name,None)
os.execv(tool,[tool,*sys.argv[5:]])
'''


def native_command(case, inputs, environment, selected, label, arguments):
    """Credentials are file inputs. Native output stays on the private channel."""
    argv = [inputs.tools['python'], '-c', BOUND_OPENSSL, selected['executable'], selected['sha256'],
            selected['library']['path'], selected['library']['sha256'], *map(str, arguments)]
    return case.private_operation(label, argv, case.work, environment, inputs)


def certificate_fixtures(case, inputs, environment, selected, payload):
    recipients = {}
    for person, key_options in (('alice', ['rsa:2048']), ('bob', ['ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1'])):
        key, certificate = payload / (person + '.key'), payload / (person + '.crt')
        recipients[person] = {'key': key, 'certificate': certificate}
        label = 'fixture-' + person + '-certificate'
        arguments = ['req', '-new', '-x509', '-newkey', *key_options, '-noenc', '-subj', '/CN=' + person,
                     '-days', '1', '-keyout', key, '-out', certificate]
        result = native_command(case, inputs, environment, selected, label, arguments)
        terminal_check(case, label + '-terminal-protocol', result)
        case.check(label + '-exit', result['exit'])
    paths = [path for item in recipients.values() for path in item.values()]
    observations = [file_observation(path) for path in paths]
    case.add_evidence('credential-permissions', [{name: value for name, value in item.items() if name != 'sha256'} for item in observations])
    case.check('credentials-private', all(item['private'] and item.get('bytes', 0) > 0 for item in observations))
    original = {path: sha256_file(path) for path in paths}
    case.check('recipient-credentials-distinct', all(original[recipients['alice'][name]] != original[recipients['bob'][name]]
                                                     for name in ('key', 'certificate')))
    return recipients, original
