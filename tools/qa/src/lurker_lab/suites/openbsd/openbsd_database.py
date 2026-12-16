"""Bind native OpenBSD removal metadata to its complete sealed archive."""

import hashlib
import re

from lurker_lab.common.formats.openbsd_metadata import inspect_plist, validate_dependencies
from lurker_lab.suites.schema import digest


def inspect_database(controls, audited, transaction):
    required, optional = {'+CONTENTS', '+DESC'}, {'+REQUIRING', '+REQUIRED_BY'}
    if (not isinstance(transaction, str) or re.fullmatch('[a-f0-9]{32}', transaction) is None
            or not isinstance(controls, dict) or not required <= controls.keys() or set(controls)-required-optional
            or any(not isinstance(data, bytes) or len(data) > (32*1024**2 if name == '+CONTENTS' else 1024**2)
                   for name, data in controls.items())
            or not isinstance(audited, dict) or audited.get('valid') is not True or audited.get('scripts_absent') is not True
            or not isinstance(audited.get('control_sha256'), dict) or set(audited['control_sha256']) != required):
        raise ValueError('OpenBSD registration has scripts, missing controls or an invalid sealed archive identity')
    version = audited['version']
    if not isinstance(version, str) or len(version) > 100 or re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', version) is None:
        raise ValueError('OpenBSD installed registration has an invalid package version')
    dependencies = validate_dependencies(audited['dependencies'])
    needed = controls.get('+REQUIRING', b'')
    owners = needed.decode('ascii', errors='strict').splitlines()
    if (sorted(owners) != sorted(record[1] for record in dependencies.values()) or len(owners) != len(set(owners))
            or (needed and (not needed.endswith(b'\n') or b'\r' in needed))):
        raise ValueError('OpenBSD installed dependency owners differ from the sealed archive')
    if controls.get('+REQUIRED_BY', b'') != b'':
        raise ValueError('OpenBSD candidate has dependent packages and cannot be removed')
    # Native pkg_add inserts exactly this source URL after the package name.
    # Admit that one record, then verify every remaining byte and directive.
    lines = controls['+CONTENTS'].splitlines(keepends=True)
    expected = ('@url file:/usr/local/share/lurker-lab/openbsd-candidates/'+transaction+'/lurker-'+version+'.tgz\n').encode()
    if len(lines) < 2 or lines[0] != ('@name lurker-'+version+'\n').encode() or lines[1] != expected:
        raise ValueError('OpenBSD installed source URL does not identify its protected candidate')
    normalized = lines[0]+b''.join(lines[2:])
    if (hashlib.sha256(normalized).hexdigest() != digest(audited['control_sha256']['+CONTENTS'])
            or hashlib.sha256(controls['+DESC']).hexdigest() != digest(audited['control_sha256']['+DESC'])):
        raise ValueError('OpenBSD installed controls differ from the complete sealed archive')
    plist = inspect_plist(normalized, audited['files'], version, audited['architecture'], dependencies,
                          audited['wantlibs'], audited['sizes'], controls['+DESC'])
    return {'schema': 1, 'valid': True, 'name': 'lurker-'+version, 'scripts_absent': True,
            'control_sha256': {name: hashlib.sha256(data).hexdigest() for name, data in sorted(controls.items())},
            'plist': plist, 'dependent_packages': [], 'required_packages': sorted(owners)}
