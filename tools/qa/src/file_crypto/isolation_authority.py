"""Choose existing native administrator guards without importing them as root."""

import importlib
import platform


def native_guards(system):
    if system == 'OpenBSD':
        from lurker_lab.common import openbsd_guard
        return openbsd_guard
    names = {'Linux': 'linux.linux_guard', 'FreeBSD': 'packages.pkg_guard', 'DragonFly': 'packages.pkg_guard',
             'NetBSD': 'netbsd.netbsd_guard'}
    if system not in names:
        raise ValueError('file isolation has no administrator adapter for this OS')
    return importlib.import_module('lurker_lab.suites.' + names[system])


def administrator_python(system):
    if system in {'FreeBSD', 'DragonFly'}:
        from lurker_lab.suites.packages.pkg_program import administrator_python as select
        return select()
    return native_guards(system).administrator_python()


def root_path(value, directory=False):
    return native_guards(platform.system()).root_path(value, directory)


def root_directory(value, mode=0o700):
    return native_guards(platform.system()).root_directory(value, mode)


def guard_owner(owner):
    return native_guards(platform.system()).guard_owner(owner)
