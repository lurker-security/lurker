"""Coordinator settings shared with the standalone playbook."""

import tomllib

from .inventory import default_site_path


def read_test_modules():
    path = default_site_path().with_name("test-modules.toml")
    modules = tomllib.loads(path.read_text(encoding="utf-8"))
    if (modules.keys() != {"desktop", "experimental_filesystems"}
            or type(modules["desktop"]) is not bool
            or modules["experimental_filesystems"] is not False):
        raise ValueError(f"Invalid test modules in {path}")
    return modules
