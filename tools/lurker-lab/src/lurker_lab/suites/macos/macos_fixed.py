"""Assemble fixed OS-Python code without importing user packages as root."""

import inspect

from lurker_lab.common.records import reject_constant, unique_object
from lurker_lab.suites.bundles import load_json
from .macos_copy import copy_app_files
from .macos_globals import global_installation
from .macos_guard import (MacNativeTimeout, boot_fields, guard_owner, native_query,
                          save_record, trusted_directory, trusted_path)
from .macos_tree import observe_app_files, open_app_directory, validate_app_files
from lurker_lab.suites.schema import fields


FUNCTIONS = (unique_object, reject_constant, load_json, fields, MacNativeTimeout, boot_fields,
             trusted_path, trusted_directory, save_record, guard_owner, native_query,
             validate_app_files, open_app_directory, observe_app_files, copy_app_files, global_installation)
BASE_SOURCE = 'import json\n_mac_children=[]\n' + '\n'.join(inspect.getsource(function) for function in FUNCTIONS)
