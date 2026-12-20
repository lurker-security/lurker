"""Run independent M05 extra reopens on the two native file routes."""

from pathlib import Path

from lurker_lab.common.records import json_bytes, sha256_file
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.planning.catalog import assertion
from .macos_guard import boot_fields
from .macos_image_case import MacImageLifecycle, admit_image_case, mount_permissions
from .macos_image_recipe import macos_image_recipe
from lurker_lab.suites.storage.payload_spec import payload_expectations, storage_sources
from lurker_lab.suites.storage.storage_case_inputs import prepare_storage_case_inputs


OPERATION = 'macos-native-reopen'
MOUNTS = (('initial', 'write'), ('append', 'append'), ('verify', 'verify'), ('extra', 'verify'))
BOOT = ['/usr/sbin/sysctl', '-n', 'kern.bootsessionuuid']


def macos_reopen_recipe(backend):
    original = macos_image_recipe(backend)
    prefix = [step for step in original['assertions'] if step['id'] in {
        'installed-artifact-match', 'native-inventory-readable', 'create-terminal-protocol', 'create-exit',
        'private-image-created', 'create-left-image-detached', 'image-level-encryption', 'new-apfs-volume-locked'}]
    prefix.insert(1, assertion('pinned-inputs-match'))
    prefix.append(assertion('initial-boot-matched'))
    for label, _ in MOUNTS:
        prefix.extend((assertion(label + '-terminal-protocol'), assertion(label + '-exit', 0),
                       assertion(label + '-volume-identified'), assertion(label + '-payload-matches'),
                       assertion(label + '-volume-before-close'), assertion(label + '-close-exit', 0),
                       assertion(label + '-detached')))
    prefix.extend((assertion('final-boot-matched'), assertion('cleanup-complete')))
    parameters = {name: value for name, value in original['parameters'].items() if name != 'payload_sha256'}
    return original | {'id': 'M05', 'key': original['key'].replace('/M01/', '/M05/'), 'operation': OPERATION,
                       'requires': [original['key']], 'assertions': prefix,
                       'parameters': parameters | {'inputs': storage_sources()}}


def reopen_boot(lifecycle, label):
    reported = boot_fields(lifecycle.native(label, BOOT).decode('ascii'))
    if not isinstance(reported, str):
        raise ValueError('native Mac reopen requires a boot session UUID')
    lifecycle.case.add_evidence(label + '-identity', {'boot_session_uuid': reported})
    return reported


def macos_payload_receipt(lifecycle, label, phase, mount, *, compiled=None):
    inputs, case = lifecycle.inputs, lifecycle.case
    if inputs.tools_archive is None or sha256_file(inputs.tools_archive) != inputs.tools_sha256:
        raise ValueError('Mac mounted payload worker differs from the frozen suite tools')
    program = ('import sys;sys.path.insert(0,sys.argv.pop(1));'
               'from lurker_lab.suites.macos.macos_payload import main;raise SystemExit(main())')
    argv = [inputs.tools['python'], '-I', '-S', '-B', '-c', program, str(inputs.tools_archive)]
    request = {'schema': 1, 'phase': phase, 'journal': str(case.work / ('mounted-' + label)),
               'inputs': str(lifecycle.payload_inputs), 'mount': mount}
    if compiled is not None:
        request['compiled'] = compiled
    result = case.operation(label + '-payload', argv, case.work, lifecycle.environment,
                            timeout_seconds=120, control_input=json_bytes(request))
    observed = {}
    if result['status'] == 'completed' and not case.retained:
        try:
            with Path(result['log']).open('rb') as stream:
                packet = stream.read(1024**2 + 1)
            if len(packet) <= 1024**2:
                observed = load_json(packet)
        except (OSError, ValueError, AttributeError, TypeError, KeyError):
            observed = {}
    case.add_evidence(label + '-payload-observation', observed)
    return result | {'argv': argv}, observed


def macos_payload_bound(observed, lifecycle, phase, mount, compiled):
    native = observed['mount']
    same = native == mount if compiled is not None else (
        native['mountpoint'] == mount['mountpoint'] and native['volume_uuid'] == mount['uuid']
        and native['source'] == '/dev/' + mount['volume'])
    return observed.get('schema') == 1 and observed['phase'] == phase and observed['uid'] == lifecycle.identity.uid and same


def reopen_payload(lifecycle, label, phase, mount, *, compiled=None):
    result, observed = macos_payload_receipt(lifecycle, label, phase, mount, compiled=compiled)
    try:
        files = {name: {key: record[key] for key in ('bytes', 'sha256')}
                 for name, record in observed['files'].items()}
        matched = (result['exit'] == 0 and observed['status'] == 'PASS'
                   and macos_payload_bound(observed, lifecycle, phase, mount, compiled) and files == payload_expectations(phase))
    except (AttributeError, TypeError, KeyError):
        matched = False
    lifecycle.case.check(label + '-payload-matches', matched, argv=result['argv'], exit_value=result['exit'],
               duration_ms=result['duration_ms'], log=result['published_log'])


class MacReopenLifecycle(MacImageLifecycle):
    def __init__(self, case, inputs, state, backend, identity, archive):
        super().__init__(case, inputs, state, backend)
        self.identity = identity
        self.payload_inputs = prepare_storage_case_inputs(case, archive)

    def boot(self, label):
        return reopen_boot(self, label)

    def payload(self, label, phase):
        self.case.add_evidence(label + '-root-permissions', mount_permissions(self.mountpoint, self.volume['volume']))
        mount = {'mountpoint': self.mountpoint, 'volume': self.volume['volume'], 'uuid': self.volume['uuid']}
        reopen_payload(self, label, phase, mount)

    def exercise(self, passphrase):
        case = self.case
        expected_uuid = self.create_image(passphrase)
        original_boot = boot_fields(self.identity.boot)
        case.check('initial-boot-matched', self.boot('boot-before') == original_boot)
        for label, phase in MOUNTS:
            self.terminal(label, 'mount', [str(self.source), self.mountpoint], passphrase)
            self.volume = self.observe(label + '-mounted')
            if expected_uuid is None:
                expected_uuid = self.volume['uuid']
            case.check(label + '-volume-identified', self.volume['uuid'] == expected_uuid)
            self.payload(label, phase)
            self.close(label + '-close', label + '-volume-before-close')
            case.check(label + '-detached', self.detached(label + '-after-close'))
            self.volume = None
        case.check('final-boot-matched', self.boot('boot-after') == original_boot)


def macos_reopen_case(case, inputs, identity, state, archive):
    backend = case.recipe['parameters']['backend']
    admit_image_case(case, identity, macos_reopen_recipe(backend))
    MacReopenLifecycle(case, inputs, state, backend, identity, archive).run()
