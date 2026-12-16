"""Pinned runtime inputs and file inventory without installer operations."""

from importlib.resources import files
import json
from pathlib import Path

from .records import sha256_file


PROBE = '''import importlib.metadata as metadata,json,pathlib,sys
site=pathlib.Path(sys.argv[1]);sys.path.insert(0,str(site))
import jinja2,markupsafe
assert all(pathlib.Path(module.__file__).resolve().is_relative_to(site.resolve()) for module in (jinja2,markupsafe))
print(json.dumps({name:metadata.version(name) for name in ('Jinja2','MarkupSafe','setuptools')},sort_keys=True))
'''
DMG_PROBE = '''import importlib.metadata as metadata,json,pathlib,sys,tempfile
site=pathlib.Path(sys.argv[1]);sys.path.insert(0,str(site))
import ds_store,mac_alias
assert all(pathlib.Path(module.__file__).resolve().is_relative_to(site.resolve()) for module in (ds_store,mac_alias))
with tempfile.TemporaryDirectory(prefix='lurker-dmg-runtime-') as temporary:
 root=pathlib.Path(temporary);payload=root/'probe.txt';payload.write_bytes(b'private DMG runtime probe')
 # Alias serialization belongs to the packager's HFS+ image. APFS file IDs
 # can exceed the 32-bit CNID fields in the legacy HFS alias format.
 assert isinstance(mac_alias.Alias.for_file(str(payload)),mac_alias.Alias)
 with ds_store.DSStore.open(str(root/'.DS_Store'),'w+') as store:store['.']['vstl']=('type',b'icnv')
 with ds_store.DSStore.open(str(root/'.DS_Store'),'r') as store:assert len(list(store))==1
print(json.dumps({name:metadata.version(name) for name in ('ds-store','mac-alias','setuptools')},sort_keys=True))
'''
RUNTIMES = {
    "report": {"role": "report-runtime", "capability": "report.runtime", "prefix": "report", "probe": PROBE,
               "filename": "report_inputs.json", "packages": ("Jinja2", "MarkupSafe")},
    "macos-dmg": {"role": "macos-dmg-runtime", "capability": "build.macos-dmg-runtime", "prefix": "macos-dmg", "probe": DMG_PROBE,
                  "filename": "macos_dmg_inputs.json", "packages": ("ds-store", "mac-alias")},
}


def inputs(kind="report"):
    if kind not in RUNTIMES:
        raise ValueError("unknown private Python runtime")
    specification = RUNTIMES[kind]
    value = json.loads(files("lurker_lab.common").joinpath(specification["filename"]).read_bytes())
    if value.get("schema") != 1 or set(value.get("packages", {})) != {"pip", "setuptools", *specification["packages"]}:
        raise ValueError("invalid private Python dependency lock")
    return value


def inventory(site):
    if Path(site).is_symlink() or not Path(site).is_dir():
        raise ValueError("private report runtime must be a real directory")
    result = {}
    for path in sorted(Path(site).rglob("*")):
        if path.is_symlink() or (not path.is_dir() and not path.is_file()):
            raise ValueError("private report runtime contains a link or special file")
        if "__pycache__" in path.parts or path.suffix in {".pyc", ".pyo"}:
            raise ValueError("private report runtime contains unverified bytecode")
        if path.is_file():
            if path.stat().st_nlink != 1:
                raise ValueError("private report runtime contains a hardlink")
            result[str(path.relative_to(site))] = {"sha256": sha256_file(path), "mode": path.stat().st_mode & 0o777}
    if not result:
        raise ValueError("private report runtime has no installed files")
    return result
