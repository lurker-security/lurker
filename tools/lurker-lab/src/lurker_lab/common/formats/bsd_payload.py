"""Validate a complete BSD candidate inventory under its native package prefix."""

from lurker_lab.common.validation import digest, evidence_path, fields


def validate_bsd_files(files, prefix):
    if prefix not in ('usr/local/', 'usr/pkg/'):
        raise ValueError('BSD candidate requires an admitted native package prefix')
    products = {prefix + 'bin/' + name for name in ('lurker', 'lurker-helper', 'lurker-desktop')}
    manifest = prefix + 'share/lurker/manifest.json'
    if not isinstance(files, dict) or not 0 < len(files) <= 250000 or not products | {manifest} <= files.keys():
        raise ValueError('BSD candidate expectation omits required product files or exceeds its bounds')
    for name, record in files.items():
        evidence_path(name)
        if name not in products and not name.startswith((prefix + 'libexec/lurker/', prefix + 'share/lurker/')):
            raise ValueError('BSD candidate expectation contains an unrelated native path')
        if not isinstance(record, dict):
            raise ValueError('BSD candidate expectation must be a file record')
        if set(record) == {'symlink'}:
            if not isinstance(record['symlink'], str) or not record['symlink'] or '\0' in record['symlink']:
                raise ValueError('BSD candidate symlink expectation is invalid')
        else:
            fields(record, 'sha256 executable')
            digest(record['sha256'])
            if type(record['executable']) is not bool:
                raise ValueError('BSD candidate executable expectation must be a boolean')
    if any(files[name].get('executable') is not True for name in products) or files[manifest].get('executable') is not False:
        raise ValueError('BSD candidate products or manifest have the wrong file type or executable mode')
    return files
