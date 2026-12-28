"""Validate a complete BSD candidate inventory under its native package prefix."""

from lurker_build.common.recipes.desktop_assets import DESKTOP_PATHS
from lurker_build.common.formats.pkg_package import validate_files
from lurker_build.common.validation import digest, evidence_path, fields


def validate_bsd_files(files, prefix):
    if prefix not in ('usr/local/', 'usr/pkg/'):
        raise ValueError('BSD candidate requires an admitted native package prefix')
    products = {prefix + 'bin/' + name for name in ('lurker', 'lurker-helper', 'lurker-desktop')}
    manifest = prefix + 'share/lurker/manifest.json'
    if not isinstance(files, dict) or not 0 < len(files) <= 250000 or not products | {manifest} <= files.keys():
        raise ValueError('BSD candidate expectation omits required product files or exceeds its bounds')
    desktop = {prefix + name for name in DESKTOP_PATHS}
    if not desktop <= files.keys():
        raise ValueError("BSD package lacks the desktop launcher or icons")
    for name, record in files.items():
        evidence_path(name)
        if name not in products and name not in desktop and not name.startswith((prefix + 'libexec/lurker/', prefix + 'share/lurker/')):
            raise ValueError('BSD candidate expectation contains an unrelated native path')
        if not isinstance(record, dict):
            raise ValueError('BSD candidate expectation must be a file record')
        if name in desktop and record.get("executable") is not False:
            raise ValueError("BSD desktop assets must be regular non-executable files")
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


def payload_expectations(staged, product, identity):
    observation = staged["observation"]
    manifest = observation["manifest"]
    prefix = {"FreeBSD": "usr/local/", "DragonFly": "usr/local/", "NetBSD": "usr/pkg/", "OpenBSD": "usr/local/"}.get(identity.system)
    if (observation.get("valid") is not True or observation["archive_sha256"] != staged["sha256"]
            or observation["source_commit"] != product["commit"] or manifest["source_commit"] != product["commit"]
            or prefix is None or manifest["os"] != identity.system
            or manifest["architecture"] != identity.arch):
        raise ValueError("native PKG requires the verified stage for this product and native platform")
    files = {prefix + name: dict(record) for name, record in manifest["files"].items()}
    files[prefix + "share/lurker/manifest.json"] = {"sha256": digest(observation["manifest_sha256"]), "executable": False}
    if identity.system in {"NetBSD", "OpenBSD"}:
        validate_bsd_files(files, prefix)
    else:
        validate_files(files)
    return files
