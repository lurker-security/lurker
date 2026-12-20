"""Assemble a fixed, standard-library-only native administrator verifier."""

import inspect
from pathlib import Path

from lurker_lab.common.recipes.desktop_assets import DESKTOP_PATHS, bsd_conflicts
from lurker_lab.common.records import reject_constant, sha256_file, unique_object
from lurker_lab.suites.bundles import load_json
from lurker_lab.common.formats.elf_libraries import dynamic_strings, elf_library_names
from lurker_lab.common.recipes.pkg_inputs import administrator_file
from lurker_lab.common.formats.pkg_package import CONTROL, MANIFEST_FIELDS, PREFIX, PRODUCTS, inspect_pkg, native_checksums, validate_dependencies, validate_files
from lurker_lab.suites.schema import digest, evidence_path, fields, text
from lurker_lab.common.formats.unix_stage import link_target, resolve_link
from lurker_lab.common.formats.pkg_package import runtime_setup


FUNCTIONS = (runtime_setup, unique_object, reject_constant, load_json, sha256_file, fields, text, digest, evidence_path,
             link_target, resolve_link, native_checksums, validate_files, validate_dependencies, dynamic_strings,
             elf_library_names, inspect_pkg)
CONFLICTS = bsd_conflicts(PREFIX)
AUDITOR_SOURCE = "import hashlib,io,json,re,stat,tarfile\nfrom pathlib import Path,PurePosixPath\n"
AUDITOR_SOURCE += "DESKTOP_PATHS=" + repr(sorted(DESKTOP_PATHS)) + "\nCONFLICTS=" + repr(CONFLICTS) + "\n"
AUDITOR_SOURCE += "\n".join(name + "=" + ("set(" + repr(sorted(value)) + ")" if isinstance(value, set) else repr(value)) for name, value in (
    ("PREFIX", PREFIX), ("PRODUCTS", PRODUCTS), ("CONTROL", CONTROL), ("MANIFEST_FIELDS", MANIFEST_FIELDS))) + "\n"
AUDITOR_SOURCE += "\n".join(inspect.getsource(function) for function in FUNCTIONS)


def administrator_python():
    for name in ("python3.15", "python3.14", "python3.13", "python3.12", "python3.11", "python3"):
        path = Path("/usr/local/bin") / name
        if path.exists():
            resolved, _ = administrator_file(path)
            if not resolved.startswith("/usr/local/bin/"):
                raise ValueError("native administrator Python resolves outside its OS package prefix")
            return resolved
    raise ValueError("native administrator Python is unavailable")
