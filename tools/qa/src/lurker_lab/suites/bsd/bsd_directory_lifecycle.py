"""Use the verified native BSD preferences fixture for the V02 payload."""

from .bsd_directory_access import bsd_directory_access_and_features
from lurker_lab.suites.directories.directory_lifecycle import directory_lifecycle_assertions, exercise_directory_lifecycle
from lurker_lab.suites.storage.payload_spec import storage_sources
from lurker_lab.suites.planning.qualification_scope import storage_scope_keys
from lurker_lab.suites.storage.storage_case_inputs import prepare_storage_case_inputs


def bsd_directory_lifecycle_recipe(preferences):
    key = preferences['key'].replace('/R02/', '/V02/')
    host = preferences['host']
    if preferences['id'] != 'R02' or key not in storage_scope_keys(host):
        raise ValueError('V02 requires a directory backing in its native BSD profile')
    filesystem = key.split('/')[3]
    parameters = preferences['parameters'] | {'inputs': storage_sources()}
    checks = directory_lifecycle_assertions(filesystem, ('installed-artifact-match',))
    return preferences | {'id': 'V02', 'key': key, 'suite': 'storage', 'parameters': parameters, 'assertions': checks}


def run_bsd_directory_case(lifecycle, archive):
    if lifecycle.case.recipe['id'] in {'R03', 'V02', 'Y04'}:
        prepare_storage_case_inputs(lifecycle.case, archive)
    return lifecycle.run()


def exercise_bsd_directory_lifecycle(lifecycle, secret):
    observe = lifecycle.observe_go_mount if lifecycle.case.recipe['id'] == 'Y04' else None
    return exercise_directory_lifecycle(lifecycle, secret, bsd_directory_access_and_features, mount_observations=observe)
