#!/usr/bin/env python3
"""Build private Linux crypto backends; never install, elevate, or change the host.

Upstream encryption and filesystem implementations stay in external processes.
Only the small, reviewed integration patches are part of the Lurker repository.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "tools/lurker-build/src/lurker_build/common"))
try:
    from linux_sources import SOURCES, SOURCE_ARCHIVE_SHA256, prepare, run
finally:
    sys.path.pop(0)


def publish_creator(source, output):
    output.mkdir(parents=True, exist_ok=True)
    temporary = output / "lurker-veracrypt-create.tmp"
    shutil.copy2(source / "src/Main/veracrypt", temporary)
    temporary.chmod(0o755)
    run(["strip", "--strip-unneeded", temporary])
    version = subprocess.check_output([temporary, "--lurker-creator-version"], text=True).strip()
    if version != "lurker-creator-1":
        raise RuntimeError("Invalid private VeraCrypt creator")
    temporary.replace(output / "lurker-veracrypt-create")
    licenses = output / "licenses"
    licenses.mkdir(exist_ok=True)
    shutil.copy2(source / "License.txt", licenses / "VeraCrypt.txt")
    (output / "creator-source.json").write_text(json.dumps({
        "source": SOURCES["veracrypt-create"],
        "source_archive_sha256": SOURCE_ARCHIVE_SHA256["veracrypt-create"],
        "patch_sha256": hashlib.sha256((ROOT / "lurker/native/linux/userspace/patches/veracrypt-create.patch").read_bytes()).hexdigest(),
        "binary_sha256": hashlib.sha256((output / "lurker-veracrypt-create").read_bytes()).hexdigest(),
    }, indent=2) + "\n")



def build_module(name):
    location = Path(__file__).with_name(name + '.py')
    spec = importlib.util.spec_from_file_location(name, location)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def build_cpp(source, flags, wx_metadata, jobs):
    wanted = {"flags": flags, "wx_inputs": wx_metadata["inputs"], "wx_static_libraries": wx_metadata["static_libraries"]}
    binding = source / '.lurker-build-inputs.json'
    previous = json.loads(binding.read_text()) if binding.exists() else None
    if previous != wanted and any((source / 'src').rglob('*.o')):
        # Only these small VC trees are cleaned. Never discard the unchanged
        # multi-gigabyte LKL object cache because a wx/toolchain input changed.
        run(['make', '-C', source / 'src', 'clean', *flags])
    run(['make', '-C', source / 'src', f'-j{jobs}', *flags])
    temporary = binding.with_suffix('.json.tmp')
    temporary.write_text(json.dumps(wanted, indent=2, sort_keys=True) + '\n')
    temporary.replace(binding)


def finalize_private_libraries(output, helper_names, wx_metadata, cache, offline):
    module = build_module('linux_private_elf')
    manifest = module.bundle(output, helper_names, cache, offline)
    notices = []
    directory = output / 'licenses/wxwidgets'
    directory.mkdir(parents=True, exist_ok=True)
    for path in wx_metadata['license_paths']:
        source = Path(path)
        target = directory / source.relative_to(wx_metadata['source_dir'])
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target); target.chmod(0o644)
        relative = str(target.relative_to(output)); notices.append(relative)
        manifest['files'][relative] = {'sha256': hashlib.sha256(target.read_bytes()).hexdigest()}
    provenance = directory / 'provenance.json'
    provenance.write_text(json.dumps({'schema': 1, 'inputs': wx_metadata['inputs'],
        'static_libraries': wx_metadata['static_libraries'], 'license_files': notices}, indent=2, sort_keys=True) + '\n')
    provenance.chmod(0o644)
    relative = str(provenance.relative_to(output))
    manifest['files'][relative] = {'sha256': hashlib.sha256(provenance.read_bytes()).hexdigest()}
    manifest['static_libraries'] = [{'name': 'wxWidgets', 'provenance': relative, 'license_files': notices}]
    (output / 'private-libraries.json').write_text(json.dumps(manifest, indent=2, sort_keys=True) + '\n')
    creator = output / 'creator-source.json'
    information = json.loads(creator.read_text())
    information['binary_sha256'] = hashlib.sha256((output / 'lurker-veracrypt-create').read_bytes()).hexdigest()
    information['private_libraries_sha256'] = hashlib.sha256((output / 'private-libraries.json').read_bytes()).hexdigest()
    creator.write_text(json.dumps(information, indent=2, sort_keys=True) + '\n')
    return manifest


def publish_crypto_manifest(output):
    """Describe only independent crypto inputs, never a bundled filesystem driver."""
    if any((output / name).exists() for name in ("lurker-fs", "lklfuse")):
        raise RuntimeError("Private crypto artifact must not contain a filesystem driver")
    manifest = {"schema": 1, "protocol": "lurker-userspace-4",
        "contract": "private-crypto-external-filesystem",
        "source": SOURCES["veracrypt"],
        "source_archive_sha256": SOURCE_ARCHIVE_SHA256["veracrypt"],
        "patch_sha256": hashlib.sha256((ROOT / "lurker/native/linux/userspace/patches/veracrypt.patch").read_bytes()).hexdigest(),
        "binary_sha256": hashlib.sha256((output / "lurker-veracrypt").read_bytes()).hexdigest(),
        "private_libraries_sha256": hashlib.sha256((output / "private-libraries.json").read_bytes()).hexdigest()}
    (output / "userspace-crypto-source.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-dir", type=Path, default=ROOT / "target/userspace/src")
    parser.add_argument("--output-dir", type=Path, default=ROOT / "lurker/target/release/userspace")
    parser.add_argument("--wx-cache-dir", type=Path, default=ROOT / "target/private-wx-linux")
    parser.add_argument("--tool-cache-dir", type=Path, default=ROOT / "target/private-elf-cache")
    parser.add_argument("--jobs", type=int, default=min(8, os.cpu_count() or 2))
    parser.add_argument("--offline", action="store_true")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--only-creator", action="store_true", help="Build only the private header/container creator")
    mode.add_argument("--crypto-only", action="store_true", help="Build private crypto and creator only (the default); the filesystem helper is staged separately")
    args = parser.parse_args()
    if sys.platform != "linux":
        parser.error("These helpers are Linux-only.")
    if os.geteuid() == 0:
        parser.error("Build as your normal user, without sudo.")
    if args.jobs < 1:
        parser.error("--jobs must be positive.")
    required = ["gcc", "g++", "make", "pkg-config", "patch", "strip", "readelf"]
    for tool in required:
        if not shutil.which(tool):
            parser.error(f"Required build tool not found: {tool}")
    run(["pkg-config", "--exists", "fuse3"])
    output = args.output_dir.resolve()
    if any((output / name).exists() for name in ("lurker-fs", "lklfuse")):
        parser.error("Output contains a filesystem driver; use a fresh crypto-only output directory")
    names = ["veracrypt-create"] if args.only_creator else ["veracrypt-create", "veracrypt"]
    sources = {name: prepare(name, args.source_dir.resolve(), args.offline) for name in names}
    vc = sources["veracrypt-create"]
    wx_config, wx_metadata = build_module("linux_wx").build(args.wx_cache_dir, args.jobs, args.offline)
    flags = ["NOGUI=1", "WITHFUSE3=1", "WX_CONFIG=" + str(wx_config)]
    if not shutil.which("yasm"):
        flags.append("NOASM=1")
    build_cpp(vc, flags, wx_metadata, args.jobs)
    if args.only_creator:
        publish_creator(vc, args.output_dir.resolve())
        finalize_private_libraries(args.output_dir.resolve(), ["lurker-veracrypt-create"], wx_metadata, args.tool_cache_dir, args.offline)
        return
    build_cpp(sources["veracrypt"], flags, wx_metadata, args.jobs)
    output.mkdir(parents=True, exist_ok=True)
    binary = sources["veracrypt"] / "src/Main/veracrypt"
    temporary = output / "lurker-veracrypt.tmp"
    shutil.copy2(binary, temporary)
    temporary.chmod(0o755)
    run(["strip", "--strip-unneeded", temporary])
    version = subprocess.check_output([temporary, "--lurker-userspace-version"], text=True, timeout=5).strip()
    if version != "lurker-userspace-4":
        raise RuntimeError("Invalid private crypto helper protocol")
    temporary.replace(output / "lurker-veracrypt")
    publish_creator(vc, output)
    finalize_private_libraries(output, ["lurker-veracrypt", "lurker-veracrypt-create"], wx_metadata, args.tool_cache_dir, args.offline)
    publish_crypto_manifest(output)
    print(f"Private crypto helpers built in {output}. Stage the filesystem helper separately.")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
