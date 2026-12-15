"""Run the native DragonFly gocryptfs source and target replacement case."""

import os
from pathlib import Path
import platform
import re
import shutil
import stat
import tempfile
from zipfile import ZipFile

from lurker_lab.common.records import atomic_bytes, sha256_file
from lurker_lab.suites.bsd.bsd_reader_admin import bounded_regular_file
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.planning.catalog import assertion, key_for
from lurker_lab.suites.packages.installed import installed_candidate, private_environment
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from lurker_lab.suites.interfaces.private_cleanup import cleanup_private_trees
from lurker_lab.suites.storage.storage_inventory import capture_storage


OPERATION = 'dragonfly-go-replacement'
SCRIPTS = ('recovery.py', 'product.py', 'pilot.py', 'backing.py')
CHECKS = (
    'public source refusal leaves no empty session', 'public target refusal leaves no empty session',
    'source replacement preserves the native FSID', 'source replacement does not replace the live mount',
    'replacement source untouched', 'original source restored', 'held source preserved ciphertext across ancestor rename',
    'target replacement preserves the native FSID', 'old target replacement untouched', 'target ancestor rename retains original data',
    'prepare refusal is an unsuccessful backend result', 'prepare refusal starts no backend or native mount',
    'failed startup is archived without claiming clean close', 'retry after prepare refusal preserves data',
    'all new active sessions closed',
)
RUN_CONTROL = '''import os,runpy,sys
from pathlib import Path
script,job,fixture=sys.argv[1:]
os.environ['LURKER_TEST_JOB_DIR']=job
sys.path.insert(0,str(Path(script).parent))
sys.argv=[script,'--product-prefix','/usr/local','--fixture-root',fixture]
runpy.run_path(script,run_name='__main__')
'''


def dragonfly_go_replacement_recipe():
    host = 'dragonflybsd'
    return {'schema': 1, 'key': f'{host}/Y05/gocryptfs/none/none/none/mixed/helper/passphrase/none/replacement',
            'id': 'Y05', 'host': host, 'suite': 'platform', 'operation': OPERATION, 'artifact_kind': 'installed',
            'timeout_seconds': 1800, 'requires': [key_for(host, 'B05')], 'fixture': 'private-files',
            'privilege': 'mixed', 'phase': 'exercise', 'cleanup': 'release-owned-storage', 'parameters': {},
            'assertions': [assertion(name) for name in ('installed-artifact-match', 'storage-inventory-readable',
                           'replacement-controls-passed', 'installed-source-unchanged',
                           'native-inventory-restored', 'cleanup-complete')]}


def replacement_receipt(record, root, commit, files):
    if not isinstance(record, dict):
        record = {}
    checks = record.get('checks')
    fsids = {kind: record.get(f'{kind}_replacement_fsid') for kind in ('source', 'target')}
    fsids = {kind: value if isinstance(value, str) and re.fullmatch(r'[0-9a-f]{16}', value) else None
             for kind, value in fsids.items()}
    evidence = {'checks': [], 'fsids': fsids, 'status': record.get('status')}
    if (isinstance(checks, list) and len(checks) <= 100
            and all(isinstance(item, dict) and set(item) == {'name', 'passed'} and isinstance(item['name'], str)
                    and 0 < len(item['name']) <= 96 and type(item['passed']) is bool for item in checks)):
        evidence['checks'] = checks
    manifest = record.get('manifest', {})
    hashes = manifest.get('sha256', {}) if isinstance(manifest, dict) else {}
    expected = ('bin/lurker', 'bin/lurker-helper', 'libexec/lurker/backends/gocryptfs',
                'libexec/lurker/backends/lurker-dragonfly-native')
    matched = (isinstance(hashes, dict) and isinstance(manifest, dict) and manifest.get('source') == commit
               and all('usr/local/' + name in files and hashes.get(name) == files['usr/local/' + name]['sha256']
                       for name in expected))
    path = record.get('fixture')
    owned = isinstance(path, str) and (Path(path).parent == root and re.fullmatch(r'lg-recover-[a-f0-9]{12}', Path(path).name))
    passed = set(item['name'] for item in evidence['checks'] if item['passed'])
    evidence['valid'] = (record.get('status') == 'passed' and record.get('prefix') == '/usr/local' and matched
                         and bool(owned) and set(CHECKS) <= passed and all(item['passed'] for item in evidence['checks'])
                         and all(value and value != '0' * 16 for value in fsids.values()))
    return evidence


def dragonfly_go_replacement_case(case, inputs, identity, state, owner):
    expected = dragonfly_go_replacement_recipe()
    if (case.recipe != expected or case.planned['key'] != expected['key'] or identity.host_id != 'dragonflybsd'
            or identity.system != platform.system() or identity.system != 'DragonFly'
            or not 0 < os.getuid() == os.geteuid() == identity.uid
            or any(owner.get(name) != getattr(identity, name) for name in ('host_id', 'uid', 'boot', 'machine'))):
        raise ValueError('The replacement case requires its original native DragonFly login and recipe')
    if installed_candidate(case, state) != '/usr/local/bin/lurker':
        raise ValueError('The replacement case requires the original native package')
    files = state['installed']['files']
    environment = private_environment(case, inputs)
    _, before = capture_storage(case, inputs, identity, environment, 'native-storage-before')
    if before.get('valid') is not True:
        case.block('setup', {'capability': 'native-storage-inventory'})
    case.check('storage-inventory-readable', True)
    if inputs.tools_archive is None or sha256_file(inputs.tools_archive) != inputs.tools_sha256:
        raise ValueError('The replacement control requires the frozen suite archive')
    scripts = case.work / 'controls'
    scripts.mkdir(mode=0o700)
    with ZipFile(inputs.tools_archive) as archive:
        for name in SCRIPTS:
            entry = archive.getinfo('lurker_lab/_assets/dragonfly-platform/gocryptfs/' + name)
            if not 0 < entry.file_size <= 256 * 1024:
                raise ValueError('The replacement control exceeds its asset size limit')
            atomic_bytes(scripts / name, archive.read(entry))
    root = Path(tempfile.mkdtemp(prefix='lurker-y05-', dir=Path('/tmp').resolve(strict=True)))
    initial = root.lstat()
    argv = [inputs.tools['python'], '-I', '-S', '-B', '-c', RUN_CONTROL, str(scripts / 'recovery.py'), str(case.work), str(root)]
    case.cleanup = 'unknown'
    terminal = False
    clean = {'clean': False}
    try:
        result = case.operation('dragonfly-replacement', argv, case.work, environment, timeout_seconds=1500)
        receipt = {}
        if not case.retained:
            try:
                receipt = load_json(bounded_regular_file(case.work / 'go-recovery-result.json', 4 * 1024**2))
            except (OSError, ValueError):
                pass
        evidence = replacement_receipt(receipt, root, inputs.product['commit'], files)
        case.add_evidence('replacement-result', evidence)
        terminal = result['status'] == 'completed' and result['exit'] == 0 and evidence['valid'] and not case.retained
        case.check('replacement-controls-passed', terminal, exit_value=result['exit'], log=result['published_log'])
        installed = installed_package_unchanged(state)
        case.add_evidence('installed-source-final', installed)
        case.check('installed-source-unchanged', installed['bytes_match'] and installed['admin_owned'])
    finally:
        same = False
        if terminal and not case.retained:
            _, after = capture_storage(case, inputs, identity, environment, 'native-storage-after', cleanup=True)
            same = before == after
            if (same and shutil.rmtree.avoids_symlink_attacks and os.path.samestat(root.lstat(), initial)
                    and root.stat().st_uid == identity.uid and stat.S_IMODE(root.stat().st_mode) == 0o700):
                shutil.rmtree(root)
                clean = cleanup_private_trees(case)
        case.cleanup = 'clean' if clean['clean'] else 'retained'
        case.add_evidence('replacement-cleanup', {'inventory_restored': same, 'private': clean})
        if case.cleanup != 'clean' and not case.retained:
            case.retained.append({'kind': OPERATION, 'operation': str(root), 'reason': 'protocol'})
    case.check('native-inventory-restored', same)
    case.check('cleanup-complete', clean['clean'])
