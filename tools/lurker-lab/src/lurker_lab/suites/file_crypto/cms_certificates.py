"""Private native CMS recipient fixtures and executable-bound file operations."""

from lurker_lab.common.records import atomic_bytes, sha256_file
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
    ca_key, ca_cert, extensions = [payload / name for name in ('ca.key', 'ca.crt', 'certificate-extensions')]
    atomic_bytes(extensions, b'[recipient]\nsubjectKeyIdentifier=hash\nkeyUsage=keyEncipherment\n')
    commands = [('fixture-ca', ['req', '-new', '-x509', '-newkey', 'ML-DSA-65', '-noenc',
                '-subj', '/CN=Lurker qualification CA', '-days', '1', '-keyout', ca_key, '-out', ca_cert])]
    recipients = {}
    for serial, (person, size) in enumerate((('alice', 768), ('bob', 1024)), 1):
        key, public, certificate = [payload / (person + suffix) for suffix in ('.key', '.pub', '.crt')]
        recipients[person] = {'key': key, 'public': public, 'certificate': certificate}
        commands += [
            ('fixture-' + person + '-key', ['genpkey', '-algorithm', 'ML-KEM-' + str(size), '-out', key]),
            ('fixture-' + person + '-public', ['pkey', '-in', key, '-pubout', '-out', public]),
            ('fixture-' + person + '-certificate', ['x509', '-new', '-force_pubkey', public, '-subj', '/CN=Lurker qualification recipient',
                '-CA', ca_cert, '-CAkey', ca_key, '-set_serial', str(serial), '-days', '1', '-extfile', extensions,
                '-extensions', 'recipient', '-out', certificate])]
    for label, arguments in commands:
        result = native_command(case, inputs, environment, selected, label, arguments)
        terminal_check(case, label + '-terminal-protocol', result)
        case.check(label + '-exit', result['exit'])
    paths = [ca_key, ca_cert, extensions, *(path for item in recipients.values() for path in item.values())]
    observations = [file_observation(path) for path in paths]
    case.add_evidence('credential-permissions', [{name: value for name, value in item.items() if name != 'sha256'} for item in observations])
    case.check('credentials-private', all(item['private'] and item.get('bytes', 0) > 0 for item in observations))
    original = {path: sha256_file(path) for path in paths}
    case.check('recipient-credentials-distinct', all(original[recipients['alice'][name]] != original[recipients['bob'][name]]
                                                     for name in ('key', 'public', 'certificate')))
    return recipients, original
