"""Expose sibling source adapters only to pre-package archive contract tests.

Schema 1 and 2 control fixtures replay source builds. Production dispatch and
the package worker ZIP contain only this project's own code.
"""

from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import sys
from zipfile import ZipFile

import lurker_lab


for name in ("build", "environment"):
    path = Path(__file__).resolve().parents[2] / name / "src/__init__.py"
    spec = spec_from_file_location(f"lurker_lab.{name}", path)
    module = module_from_spec(spec)
    sys.modules[spec.name] = module
    setattr(lurker_lab, name, module)
    spec.loader.exec_module(module)


def load_profile(host):
    """Use historical Setup inputs solely when constructing a source-round fixture."""
    from lurker_lab.environment.profiles import load_profile as setup_profile

    return setup_profile(host, conf=Path(__file__).resolve().parents[2] / "conf")


def source_test_archive(destination):
    """B03 historically shipped its unittest recorder alongside the common tools."""
    from lurker_lab.common.records import sha256_file
    from lurker_lab.common.source import package_tools

    package_tools(destination)
    build = Path(lurker_lab.build.__file__).parent
    with ZipFile(destination, "a") as archive:
        for name in ("__init__.py", "python_tests.py"):
            archive.write(build / name, "lurker_lab/build/" + name)
    return sha256_file(destination)
