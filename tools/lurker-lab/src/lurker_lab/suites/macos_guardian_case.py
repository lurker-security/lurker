"""Check VeraCrypt file lifecycles and Apple image refusals with the native Mac guardian."""

import base64
import os
from pathlib import Path

from .age_passphrase import terminal_check
from .bundles import load_json
from .file_objects import object_snapshot
from .catalog import assertion, key_for
from .macos_guardian_evidence import (GUARDIAN_PREFIX, GUARDIAN_TOOLS, guardian_capabilities,
                                      guardian_ready, guardian_session, mount_record, private_session, registry_sessions,
                                      session_path)
from .macos_image_case import MacImageLifecycle, admit_image_case, image_identity
from lurker_lab.common.pkg_inputs import administrator_file
from .private_cleanup import cleanup_private_trees


OPERATION = 'macos-native-guardian'
ROUTES = {'btrfs': ('2.125', 2176), 'xfs': ('0.625', 640)}
GUARDIAN_QUERY = (
    'import base64,json,subprocess,sys\n'
    'result=subprocess.run(sys.argv[1:],capture_output=True)\n'
    'print(json.dumps({"frame":base64.b64encode(result.stdout).decode("ascii"),'
    '"diagnostic":result.stderr[:4096].decode("utf-8","replace")}))\n'
    'raise SystemExit(result.returncode)\n'
)


def macos_guardian_recipe(filesystem, negative=False):
    if filesystem not in ROUTES or type(negative) is not bool:
        raise ValueError('M02 requires a native Btrfs or XFS file route')
    size, mib = ROUTES[filesystem]
    variant = 'apple-refusal' if negative else 'default'
    checks = [assertion('installed-artifact-match'), assertion('native-guardian-admitted'),
              assertion('native-inventory-readable'), assertion('create-terminal-protocol'), assertion('create-exit', 0),
              assertion('private-vault-created'), assertion('create-left-no-attachment'), assertion('open-terminal-protocol'),
              assertion('open-exit', 0), assertion('native-guardian-mount-identified'), assertion('volume-before-close'),
              assertion('close-exit', 0), assertion('guardian-and-provider-released')]
    diagnostics = {}
    if negative:
        diagnostics['apple-create'] = {'ineligible': 'This filesystem has no qualified native Apple-image device route on macOS.'}
        checks.extend((assertion('apple-create-terminal-protocol'), assertion('apple-create-exit', 1),
                       assertion('apple-route-refused'), assertion('apple-resources-absent'),
                       assertion('apple-publication-absent'), assertion('original-ciphertext-unchanged')))
    checks.append(assertion('cleanup-complete'))
    return {'schema': 1, 'key': f'macos/M02/veracrypt/{filesystem}/inner/file/login-user/cli/passphrase/aes/{variant}',
            'host': 'macos', 'id': 'M02', 'suite': 'storage', 'operation': OPERATION,
            'artifact_kind': 'installed', 'timeout_seconds': 900, 'requires': [key_for('macos', 'B05')],
            'fixture': 'private-files', 'privilege': 'login-user', 'phase': 'exercise', 'cleanup': 'release-owned-storage',
            'parameters': {'backend': 'veracrypt', 'filesystem': filesystem, 'size_gb': size, 'image_mib': mib,
                           'volume_encrypted': False, 'negative': negative,
                           'private_diagnostics': diagnostics}, 'assertions': checks}


class MacVeraCryptLifecycle(MacImageLifecycle):
    def __init__(self, case, inputs, state, identity, filesystem):
        super().__init__(case, inputs, state, 'veracrypt')
        self.identity, self.filesystem = identity, filesystem
        self.source = self.source.with_name('vault.hc')
        self.session = None
        self.baseline_mounts = None

    def mounts(self, label, *, cleanup=False):
        return self.native(label + '-mounts', ['/sbin/mount'], cleanup=cleanup).decode('utf-8')

    def detached(self, label, *, cleanup=False):
        if not super().detached(label + '-disk-inventory', cleanup=cleanup):
            return False
        table = self.mounts(label, cleanup=cleanup)
        if (sorted(table.splitlines()) != self.baseline_mounts or registry_sessions() != self.baseline_sessions
                or mount_record(table, self.mountpoint) is not None
                or (self.session is not None and os.path.lexists(self.session))):
            return False
        if self.volume is not None:
            provider = Path(self.volume['provider'])
            if os.path.lexists(provider) or mount_record(table, str(provider.parent)) is not None:
                return False
            # The native close already validates the terminal peer exit. Check
            # for a remaining process with the exact original guardian path.
            operation = self.case.cleanup_operation if cleanup else self.case.operation
            command = ['/bin/ps', '-p', str(self.volume['pid']), '-o', 'comm=']
            probe = operation(label + '-process', command, self.case.work, self.environment, timeout_seconds=15)
            output = Path(probe['log']).read_text().strip()
            if not ((probe['exit'] == 1 and not output)
                    or (probe['exit'] == 0 and bool(output) and output != self.driver['path'])):
                return False
        return True

    def cleanup(self):
        try:
            if self.case.retained:
                return {'clean': False, 'problem': 'retained-command'}
            if self.baseline_mounts is None:
                return cleanup_private_trees(self.case)
            if not self.detached('veracrypt-final', cleanup=True):
                if self.volume is None or self.observe('reconcile', cleanup=True) != self.volume:
                    return {'clean': False, 'problem': 'native VeraCrypt storage ownership unresolved'}
                self.native('close-owned-vault', self.close_arguments(), cleanup=True)
                if not self.detached('veracrypt-released', cleanup=True):
                    return {'clean': False, 'problem': 'native VeraCrypt storage release unresolved'}
            return cleanup_private_trees(self.case)
        except (OSError, ValueError, TypeError, KeyError) as error:
            return {'clean': False, 'problem': str(error)}

    def create_vault(self, passphrase):
        case = self.case
        self.baseline_sessions = registry_sessions()
        self.baseline_mounts = sorted(self.mounts('veracrypt-before').splitlines())
        self.terminal('create', 'create', ['--filesystem', self.filesystem, str(self.source),
                                         case.recipe['parameters']['size_gb']], passphrase)
        self.source_identity = image_identity(self.source, self.identity.uid)
        self.session = session_path(self.source_identity)
        recorded = self.source.lstat()
        case.add_evidence('encrypted-file', {'device': recorded.st_dev, 'inode': recorded.st_ino, 'bytes': recorded.st_size,
                                             'uid': recorded.st_uid, 'mode': 0o600})
        case.check('private-vault-created', True)
        case.check('create-left-no-attachment', self.detached('veracrypt-created'))
        Path(self.mountpoint).mkdir(mode=0o700)


class MacGuardianLifecycle(MacVeraCryptLifecycle):
    def __init__(self, case, inputs, state, identity, filesystem):
        super().__init__(case, inputs, state, identity, filesystem)
        try:
            components = {name: dict(zip(('path', 'sha256'), administrator_file(GUARDIAN_PREFIX / name)))
                          for name in GUARDIAN_TOOLS}
        except (OSError, ValueError):
            case.block('setup', {'capability': 'host-native-guardian-v2', 'problem': 'administrator tool unavailable'})
        self.driver = components['lklfuse-macfuse']
        try:
            capabilities = load_json(self.native('native-driver-capabilities', [self.driver['path'], '--lurker-capabilities']))
        except (OSError, ValueError):
            if case.retained:
                case.check('native-guardian-admitted', False)
            case.block('setup', {'capability': 'host-native-guardian-v2', 'problem': 'capabilities unavailable'})
        case.add_evidence('native-driver', {'components': components, 'capabilities': capabilities})
        if not guardian_capabilities(capabilities):
            case.block('setup', {'capability': 'host-native-guardian-v2', 'problem': 'regular-file or exit protocol unavailable'})
        case.check('native-guardian-admitted', True)

    def observe(self, label, *, cleanup=False):
        if not self.source_unchanged():
            raise ValueError('guardian vault changed its original source inode')
        registry = private_session(self.session)
        observed = guardian_session(registry, self.source, self.source_identity, self.mountpoint, self.filesystem,
                                    self.driver, self.mounts(label, cleanup=cleanup))
        administrator_file(self.driver['path'], self.driver['sha256'])
        argv = [self.inputs.tools['python'], '-I', '-S', '-B', '-c', GUARDIAN_QUERY,
                self.driver['path'], '--guardian-rpc-v2', str(self.session), 'query']
        packet = load_json(self.native(label + '-native-guardian', argv, cleanup=cleanup))
        ready = guardian_ready(base64.b64decode(packet['frame'], validate=True), observed, self.identity.uid)
        case_evidence = observed | {'guardian': ready, 'registry': str(self.session), 'diagnostic': packet['diagnostic']}
        self.case.add_evidence(label + '-guardian', case_evidence)
        return case_evidence

    def exercise(self, passphrase):
        case = self.case
        self.create_vault(passphrase)
        self.terminal('open', 'mount', [str(self.source), self.mountpoint], passphrase)
        self.volume = self.observe('opened')
        case.check('native-guardian-mount-identified', True)
        self.close('close', 'volume-before-close')
        case.check('guardian-and-provider-released', self.detached('guardian-closed'))
        if case.recipe['parameters']['negative']:
            self.refuse_apple()

    def refuse_apple(self):
        case, parameters = self.case, self.case.recipe['parameters']
        target = self.source.with_name('apple.dmg')
        parent = object_snapshot(target.parent)
        if not parent['valid'] or parent['kind'] != 'directory' or os.path.lexists(target):
            raise ValueError('The Apple image refusal needs a fresh private target')
        expected_bytes = parameters['image_mib'] * 1024**2
        before = self.closed_ciphertext(expected_bytes)
        argv = [self.binary, 'create', '--type', 'apple', '--filesystem', self.filesystem, str(target), parameters['size_gb']]
        result = case.private_operation('apple-create', argv, case.work, self.environment, self.inputs, timeout_seconds=90)
        terminal_check(case, 'apple-create-terminal-protocol', result)
        case.check('apple-create-exit', result['exit'])
        case.check('apple-route-refused', result['diagnostics'].get('ineligible') is True)
        case.check('apple-resources-absent', self.detached('apple-refused'))
        case.check('apple-publication-absent', not os.path.lexists(target) and object_snapshot(target.parent) == parent)
        after = self.closed_ciphertext(expected_bytes)
        case.add_evidence('apple-refusal-ciphertext', {'before': before, 'after': after})
        case.check('original-ciphertext-unchanged', before == after)


def macos_guardian_case(case, inputs, identity, state):
    filesystem, negative = (case.recipe['parameters'][name] for name in ('filesystem', 'negative'))
    admit_image_case(case, identity, macos_guardian_recipe(filesystem, negative))
    MacGuardianLifecycle(case, inputs, state, identity, filesystem).run()


def macos_device_policy_recipe():
    return {'schema': 1, 'key': 'macos/M06/none/none/inner/device/mixed/cli/none/none/negative-policy-blocked',
            'host': 'macos', 'id': 'M06', 'suite': 'storage', 'operation': 'macos-device-policy',
            'artifact_kind': 'none', 'timeout_seconds': 60, 'requires': [], 'fixture': 'assigned-device',
            'privilege': 'mixed', 'phase': 'exercise', 'cleanup': 'not-needed', 'parameters': {'happy_only': True},
            'assertions': [assertion('device-policy-admitted')]}


def macos_device_policy(case, identity):
    admit_image_case(case, identity, macos_device_policy_recipe())
    case.block('setup', {'capability': 'physical-mac-happy-only', 'operation': 'device-create-refusals'})
