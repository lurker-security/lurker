"""Audit native NetBSD removal metadata against the sealed candidate controls."""

import hashlib

from lurker_lab.common.formats.netbsd_metadata import inspect_build_info, inspect_plist
from lurker_lab.suites.schema import digest


def inspect_database(controls, audited):
    required = {'+CONTENTS', '+COMMENT', '+DESC', '+BUILD_INFO'}
    optional = {'+REQUIRED_BY', '+INSTALLED_INFO'}
    if (not isinstance(controls, dict) or not required <= controls.keys() or set(controls) - required - optional
            or any(not isinstance(data, bytes) or len(data) > (32*1024**2 if name == '+CONTENTS' else 1024**2)
                   for name, data in controls.items())
            or not isinstance(audited, dict) or audited.get('valid') is not True or audited.get('scripts_absent') is not True
            or not isinstance(audited.get('control_sha256'), dict) or set(audited['control_sha256']) != required):
        raise ValueError('NetBSD installed registration has missing controls, scripts, special data or an invalid candidate audit')
    for name in required:
        if hashlib.sha256(controls[name]).hexdigest() != digest(audited['control_sha256'][name]):
            raise ValueError('NetBSD installed package control differs from the independently sealed archive')
    if controls.get('+REQUIRED_BY', b'') != b'':
        raise ValueError('NetBSD candidate has a dependent package and cannot be removed')
    if '+INSTALLED_INFO' in controls and controls['+INSTALLED_INFO'] not in (b'automatic=no\n', b'automatic=NO\n'):
        raise ValueError('NetBSD installed package has unexpected selection or installation metadata')
    plist = inspect_plist(controls['+CONTENTS'], audited['files'], audited['version'], audited['dependencies'], audited['native_md5'])
    build = inspect_build_info(controls['+BUILD_INFO'], audited['release'], audited['architecture'], audited['pkgtools_version'])
    return {'schema': 1, 'valid': True, 'name': 'lurker-' + audited['version'], 'scripts_absent': True,
            'control_sha256': {name: hashlib.sha256(data).hexdigest() for name, data in sorted(controls.items())},
            'plist': plist, 'build_info': build, 'dependent_packages': []}
