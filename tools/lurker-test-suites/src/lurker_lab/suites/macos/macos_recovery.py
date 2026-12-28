"""Release an original Mac machine lock after a verified B04 prelaunch failure."""

from dataclasses import asdict
import hashlib
from pathlib import Path, PurePosixPath

from lurker_lab.common.layout import qa_directory
from lurker_lab.common.lock import HostLock
from lurker_lab.common.records import atomic_bytes, atomic_json, json_bytes
from lurker_lab.common.source import private_directory
from lurker_lab.common.transport.ssh import SSH, identify
from lurker_lab.suites.bundles import load_json, regular_bytes, verify_bundle
from lurker_lab.suites.classification import case_path, classify_host
from lurker_lab.suites.collection import collection_lock
from lurker_lab.common.commands import utc_now, utc_text
from lurker_lab.suites.coordinator import round_host
from lurker_lab.suites.frozen import verify_archive
from .macos_recovery_probe import NATIVE_PROBE
from lurker_lab.suites.schema import digest


def original_round(root, frozen, host):
    plan, plan_sha = frozen['plan'], frozen['plan_sha256']
    request_bytes = regular_bytes(root, 'launch/macos/request.json')
    request_sha = hashlib.sha256(request_bytes).hexdigest()
    request = load_json(request_bytes)
    dispatch = load_json(regular_bytes(root, 'launch/macos/dispatch.json'))
    state = load_json(regular_bytes(root, 'launch/macos/state.json'))
    collection = load_json(regular_bytes(root, 'collection/macos.json'))
    terminal = state['result']
    manifest = digest(terminal['manifest_sha256'])
    if (request['round'] != plan['round'] or request['plan_sha256'] != plan_sha or request_sha != dispatch['request_sha256']
            or load_json(frozen['files']['inventory.json'])['hosts']['macos'] != request['host']
            or host.id != 'macos' or json_bytes(request['host']) != json_bytes(asdict(host))
            or terminal['round'] != plan['round'] or terminal['host'] != 'macos' or terminal['status'] != 'FAIL'
            or state['status'] != 'terminal' or terminal['lock_retained'] is not True
            or dispatch['job_root'] != state['root'] or collection['manifest_sha256'] != manifest
            or collection['host'] != 'macos' or collection['transfer'] != 'verified'):
        raise ValueError('Mac recovery requires the original terminal request and verified collected evidence')
    bundle = verify_bundle(root / 'hosts/macos' / manifest, plan['round'], 'macos', plan_sha, manifest)
    evidence = classify_host(plan, plan_sha, 'macos', bundle, frozen['catalog']['recipes'], utc_text(utc_now()))
    by_key = {case.key: case for case in evidence.cases}
    build, install = (next((row for row in plan['plan'] if row['host'] == 'macos' and row['id'] == name), None)
                      for name in ('B04', 'B05'))
    if build is None or install is None:
        raise ValueError('Mac recovery requires its planned build and installation cases')
    build_case = by_key[build['key']]
    prefix = Path(case_path(build['key'])).stem
    if (evidence.inventory is None or evidence.inventory['cleanup'] != 'retained'
            or evidence.inventory['retained'] != [prefix, 'native-process-ownership']
            or [item['kind'] for item in evidence.inventory['packages']] != ['source']
            or build_case.status != 'FAIL' or build_case.first_step != 'native-build-exit'
            or any(case.status in {'INVALID', 'MISSING'} for case in evidence.cases)):
        raise ValueError('Mac recovery requires a single retained build failure before package installation')
    for row in plan['plan']:
        if row['host'] == 'macos' and frozen['catalog']['recipes'][row['recipe_sha256']]['phase'] in {'install', 'exercise', 'finalize'}:
            outcome = by_key[row['key']]
            if outcome.status != 'BLOCKED' or outcome.reason != 'dependency':
                raise ValueError('a Mac installed-product case was not blocked by its build dependency')
    job = PurePosixPath(dispatch['job_root'])
    pipeline = str(job / 'cases' / prefix / 'native-build-pipeline')
    observed = bundle.json('evidence/' + prefix + '-macos-build-result.json')
    retained = bundle.json('evidence/' + prefix + '-retained-resources.json')
    command = bundle.json('evidence/' + prefix + '-native-build-exit-command.json')
    if (bundle.json('evidence/' + prefix + '-macos-build-commands.json') != {}
            or observed.get('built') is not False
            or command.get('status') != 'completed' or command.get('retained') is not False or command.get('exit') != 1
            or observed.get('error') != 'require a login-owned private directory: ' + str(job / 'cargo-target')
            or retained != {'resources': [{'kind': 'macos-artifact-ownership', 'operation': pipeline, 'reason': 'protocol'}]}):
        raise ValueError('Mac recovery only supports the unstarted build with a preexisting nonprivate Cargo target')
    transaction = hashlib.sha256((plan_sha + '/' + install['key']).encode()).hexdigest()[:32]
    return request, request_sha, terminal, evidence.inventory, job, prefix, transaction, command['process']


def recover_macos(root, site):
    root = Path(root)
    with collection_lock(root / 'launch'):
        return _recover_macos(root, site)


def _recover_macos(root, site):
    frozen = verify_archive(root)
    if frozen.get("plan", {}).get("schema") == 3:
        from .macos_case_recovery import recover_image
        return recover_image(root, site)
    host = round_host(frozen, 'macos')
    request, request_sha, terminal, inventory, job, prefix, transaction, build_process = original_round(root, frozen, host)
    transport = SSH(site.hosts['macos'])
    identity = identify(transport)
    round_id = request['round']
    roots = host.resolved_roots(identity.home)
    source, results = (str(PurePosixPath(roots[name]) / round_id) for name in ('source_root', 'result_root'))
    if (identity.record() != request['identity'] or inventory['boot_ids'] != [identity.boot]
            or inventory['login_uid'] != identity.uid or job != qa_directory(roots, round_id)
            or terminal['bundle'] != results + '/macos/bundle'):
        raise ValueError('original Mac host, boot or qualification paths changed')
    owner = {'schema': 1, 'token': request['token'], 'operation': round_id, 'machine': identity.machine,
             'boot': identity.boot, 'uid': identity.uid, 'host_id': 'macos'}
    lock = HostLock(transport, identity, request['token'], round_id)
    output = private_directory(root / 'recovery' / 'macos')
    released = output / 'released.json'
    manifest = terminal['manifest_sha256']
    receipt = {'schema': 1, 'round': round_id, 'host': 'macos', 'manifest_sha256': manifest}
    record = receipt | {'released': True}
    if released.is_file():
        if load_json(regular_bytes(output, 'released.json')) != record:
            raise ValueError('saved Mac recovery receipt differs from this original operation')
        return record
    current = lock.inspect()
    if current not in (None, owner):
        raise ValueError('Mac machine lock belongs to a different operation')
    if current is not None:
        original = transport.run([identity.sudo, '-n', '/bin/cat', '/opt/srv/build/lurker/protected/lab/active/owner.json']).stdout
        if load_json(original) != owner:
            raise ValueError('Mac machine lock changed during recovery')
        native = transport.run([request['python'], '-I', '-B', '-c', NATIVE_PROBE, round_id, str(job), source, results,
                                request_sha, prefix, transaction, identity.sudo], timeout=120)
        observed = load_json(native.stdout)
        if (native.stderr or observed.get('schema') != 1 or observed.get('terminal') != terminal
                or observed.get('native_resources_absent') is not True or observed['births'].get('build') != build_process):
            raise ValueError('native Mac observations differ from the original terminal evidence')
        atomic_bytes(output / 'original-owner.json', original)
        atomic_json(output / 'proof.json', receipt | {'original_request_sha256': request_sha, 'observed': observed})
        if identify(transport).record() != request['identity'] or lock.inspect() != owner:
            raise ValueError('Mac boot or machine lock changed after recovery observation')
        lock.release()
        if lock.inspect() is not None:
            raise ValueError('Mac machine lock release could not be confirmed')
    else:
        # A retry after an interrupted release can confirm absence only if this
        # recovery saved the original lock and proof before it sent the release.
        proof = load_json(regular_bytes(output, 'proof.json'))
        original = load_json(regular_bytes(output, 'original-owner.json'))
        if (original != owner or proof['original_request_sha256'] != request_sha or proof['manifest_sha256'] != manifest
                or proof['observed']['terminal'] != terminal or proof['observed']['native_resources_absent'] is not True
                or proof['observed']['births'].get('build') != build_process):
            raise ValueError('Mac recovery has no saved pre-release proof for this absent lock')
    atomic_json(released, record)
    return record
