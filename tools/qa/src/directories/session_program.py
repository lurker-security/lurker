"""Run the current folder session checks under the original login account."""

from inspect import getsource

from lurker_lab.common.records import bounded_regular_file, load_json, reject_constant, sha256_file, unique_object
from .directory_preferences import case_sessions, directory_runtime
from ..storage.storage_inventory import runtime_root


def session_program(check):
    functions = (unique_object, reject_constant, load_json, bounded_regular_file, sha256_file,
                 runtime_root, directory_runtime, case_sessions, check)
    return ("import hashlib,json,os,platform,stat,subprocess,sys\nfrom pathlib import Path\n"
            + "\n".join(map(getsource, functions))
            + f"\nprint(json.dumps({check.__name__}(json.load(sys.stdin))))\n")
