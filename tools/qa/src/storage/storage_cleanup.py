"""One ordinary close of the originally admitted frontend after a payload failure."""

from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from .storage_commands import STORAGE_COMMANDS


def cleanup_storage_close(frontend, phase):
    case=frontend.case;case.guard()
    if (phase not in {'write','append','verify'} or case.status not in {'PASS','FAIL'}
            or case.retained or frontend.binding is None or frontend.next_action not in {2,4,6}
            or STORAGE_COMMANDS[frontend.next_action]!='close-'+phase or frontend.last_dispatched!='open-'+phase):
        raise ValueError('storage cleanup requires the original completed open and cannot repeat a close')
    bound={name:frontend.state.get(name) for name in ('installed','candidate','package_transaction')}==frontend.package_state
    try:observed=installed_package_unchanged(frontend.state) if bound else {'bytes_match':False,'admin_owned':False}
    except (OSError,ValueError,KeyError,TypeError):observed={'bytes_match':False,'admin_owned':False}
    case.add_evidence('cleanup-close-'+phase+'-installed-source',observed)
    if observed.get('bytes_match') is not True or observed.get('admin_owned') is not True:
        raise ValueError('ordinary storage cleanup package identity changed')
    image,mountpoint=frontend.binding
    # Persisting the execution intent belongs to the private channel. Do not
    # dispatch a second close if that first launch or observation is uncertain.
    frontend.last_dispatched='cleanup-close-'+phase
    argv = frontend.command_argv('close-' + phase, image, mountpoint, configured_close=False)
    return case.cleanup_private_terminal_operation('close-'+phase,argv,case.work,frontend.environment,frontend.inputs)
