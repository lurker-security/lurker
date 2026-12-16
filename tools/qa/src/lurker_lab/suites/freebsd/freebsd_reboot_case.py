"""Bind FreeBSD GELI reboot to the native round and its installed candidate."""

from pathlib import Path

from lurker_lab.suites.planning.catalog import assertion, key_for
from .freebsd_shutdown import V10_KEY
from .freebsd_shutdown_payload import FIXTURE_ROOT
from lurker_lab.suites.packages.installed import installed_candidate
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from lurker_lab.suites.storage.payload_spec import payload_expectations, storage_sources
from lurker_lab.suites.planning.reboot_policy import PLATFORM_REBOOT_KEYS
from lurker_lab.suites.storage.storage_case_inputs import prepare_storage_case_inputs


OPERATION = 'freebsd-geli-reboot'
REBOOT_KEYS = {'F06': PLATFORM_REBOOT_KEYS['freebsd'], 'V10': V10_KEY}


class RebootCasePending(Exception):
    def __init__(self, request):
        self.request = request
        super().__init__('waiting for coordinator guest reboot')


def freebsd_reboot_recipe(identifier='V10'):
    return {'schema': 1, 'key': REBOOT_KEYS[identifier], 'id': identifier, 'host': 'freebsd',
            'suite': 'platform' if identifier == 'F06' else 'storage',
            'operation': OPERATION, 'artifact_kind': 'installed', 'timeout_seconds': 2400,
            'requires': [key_for('freebsd', 'B05')], 'fixture': 'private-freebsd-shutdown-image',
            'privilege': 'mixed', 'phase': 'exercise', 'cleanup': 'release-owned-storage',
            'parameters': {'inputs': storage_sources()},
            'assertions': [assertion(name) for name in ('installed-artifact-match', 'pinned-inputs-match',
                          'ordered-reboot-lifecycle-completed', 'five-reopened-file-hashes',
                          'installed-source-unchanged', 'cleanup-complete')]}


def freebsd_reboot_case(case, context):
    inputs, identity, state = (context[name] for name in ('inputs', 'identity', 'state'))
    if case.recipe != freebsd_reboot_recipe(case.recipe['id']) or identity.host_id != 'freebsd':
        raise ValueError('FreeBSD reboot requires its frozen native recipe')
    if not context['allow_reboot']:
        case.block('setup', {'capability': 'disposable-reboot-guest', 'policy': 'site-reboot-guest-unassigned'})
    if 'reboot_result' not in context:
        installed_candidate(case, state)
        payloads = prepare_storage_case_inputs(case, context['archive'])
        observation = case.operation('shutdown-cohort-plan',
                                     [identity.sudo, '-n', '/usr/sbin/service', 'lurker_shutdown', 'oneplan'],
                                     inputs.source, inputs.environment, timeout_seconds=30)
        if observation['status'] != 'completed' or case.retained:
            case.check('ordered-reboot-lifecycle-completed', False, failure_reason='timeout')
        plan = Path(observation['log']).read_text().splitlines()
        account, separator, target = plan[0].partition('\t') if len(plan) == 1 else ('', '', '')
        path = Path(target)
        if (observation['exit'] != 0 or not separator or account != 'root'
                or not path.is_relative_to(FIXTURE_ROOT) or path == FIXTURE_ROOT or '..' in path.parts):
            case.block('setup', {'capability': 'freebsd-shutdown-cohort',
                                'requirement': 'Enable the shutdown service for one private fixture mountpoint.'})
        case.cleanup = 'unknown'
        raise RebootCasePending({'target': target, 'payloads': str(payloads),
                                 'cli_sha256': state['installed']['files']['usr/local/bin/lurker']['sha256']})
    result = context['reboot_result']
    case.add_evidence('native-reboot-result', result)
    if result['status'] == 'BLOCKED':
        case.cleanup = 'not-needed'
        case.block('setup', {'capability': result['reason']})
    case.check('ordered-reboot-lifecycle-completed', result['status'] == 'PASS')
    case.check('five-reopened-file-hashes', result['files'] == payload_expectations('verify'))
    unchanged = installed_package_unchanged(state)
    case.add_evidence('installed-source-final', unchanged)
    case.check('installed-source-unchanged', unchanged['bytes_match'] and unchanged['admin_owned'])
    case.cleanup = 'clean' if result['cleanup'] == 'clean' else 'retained'
    case.check('cleanup-complete', case.cleanup == 'clean')
