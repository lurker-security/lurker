"""Verify that a wrong passphrase preserves a closed BSD file vault."""

from lurker_lab.suites.cases import matches_recipe
from lurker_lab.suites.file_crypto.age_passphrase import terminal_check
from .bsd_reader_admin import bounded_regular_file
from .bsd_veracrypt_evidence import native_session_listing
from lurker_lab.suites.planning.catalog import assertion
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from lurker_lab.suites.schema import case_key
from lurker_lab.suites.storage.storage_refusal_observation import closed_ciphertext_digest, observe_closed_refusal


ROUTES = {
    'freebsd': ('geli', 'Wrong key for md', ('kernel_mds',)),
    'dragonflybsd': ('luks1', 'No key available with this passphrase.', ('kernel_vnodes', 'kernel_mappers')),
    'netbsd': ('cgd', 'verification failed', ('kernel_cgd', 'kernel_vnodes')),
    'openbsd': ('softraid', 'softraid0: incorrect key or passphrase', ('kernel_softraid', 'kernel_vnodes')),
}


def bsd_passphrase_refusal_recipe(host, backend=None):
    from lurker_lab.suites.storage.storage_recipe import storage_smoke_recipe

    if host not in ROUTES or backend is not None and backend != ROUTES[host][0]:
        raise ValueError('BSD passphrase refusal requires its assigned file backend')
    recipe = storage_smoke_recipe(host, 'S03')
    recipe.update(id='V04', suite='storage', key=recipe['key'].replace('/S03/', '/V04/').replace('/container/', '/inner/'))
    case_key(recipe['key'])
    recipe['parameters']['private_diagnostics'] = {'wrong-passphrase': {'authentication': ROUTES[host][1]}}
    original = recipe['assertions']
    offset = next(index + 1 for index, check in enumerate(original) if check['id'] == 'close-write-native-resources-released')
    checks = [assertion(name) for name in ('wrong-passphrase-installed-source', 'wrong-passphrase-source-admitted',
                                          'wrong-passphrase-terminal-protocol', 'wrong-passphrase-refused',
                                          'wrong-passphrase-no-session', 'wrong-passphrase-ciphertext-stable')]
    return recipe | {'assertions': original[:offset] + checks + original[offset:]}


def observe_bsd_passphrase_refusal(case, frontend, fixture, secret):
    identity, claim = fixture.identity, fixture.claim
    expected = bsd_passphrase_refusal_recipe(identity.host_id, case.recipe['parameters']['profile']['backend'])
    if (not matches_recipe(case, expected) or fixture.case is not case or case.retained or fixture.uncertain
            or fixture.state['status'] != 'closed' or fixture.state['next_phase'] != 1
            or frontend.next_action != 3 or frontend.last_dispatched != 'close-write'):
        raise ValueError('Wrong BSD passphrase requires its original closed installed vault')

    def sessions(label):
        argv = [frontend.binary, 'session', '--json', '--color=never']
        result = case.operation(label, argv, case.work, fixture.environment, timeout_seconds=60)
        if result['status'] != 'completed' or result['exit'] != 0 or case.retained:
            raise ValueError('BSD passphrase refusal requires its native session inventory')
        return native_session_listing(bounded_regular_file(result['log'], 1024**2))

    installed = installed_package_unchanged(frontend.state)
    case.add_evidence('wrong-passphrase-installed', installed)
    case.check('wrong-passphrase-installed-source', installed.get('bytes_match') is True and installed.get('admin_owned') is True)
    original, before = closed_ciphertext_digest(fixture), sessions('wrong-passphrase-sessions-before')
    case.check('wrong-passphrase-source-admitted', original is not None)
    wrong = (b'X' if secret[:1] != b'X' else b'Y') + secret[1:]
    argv = frontend.command_argv('open-write', claim['image'], claim['mountpoint'])
    result = case.private_terminal_operation('wrong-passphrase', argv, case.work, fixture.environment, fixture.inputs,
                                             ['Passphrase: '], [wrong], timeout_seconds=300)
    closed, unchanged = observe_closed_refusal(case, fixture, result, original, ROUTES[identity.host_id][2], 'wrong-passphrase')
    try:
        closed = closed and sessions('wrong-passphrase-sessions-after') == before
    except (OSError, ValueError) as error:
        case.add_evidence('wrong-passphrase-session-error', {'error_type': type(error).__name__})
        closed = False
    if not closed:
        fixture.uncertain = True
    terminal_check(case, 'wrong-passphrase-terminal-protocol', result)
    case.check('wrong-passphrase-refused', result['exit'] == 1 and result['diagnostics'].get('authentication') is True)
    case.check('wrong-passphrase-no-session', closed)
    case.check('wrong-passphrase-ciphertext-stable', unchanged)
