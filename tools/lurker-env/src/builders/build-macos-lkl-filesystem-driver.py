#!/usr/bin/env python3
"""Build the native macFUSE3 driver from a verified Darwin LKL library."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "tools/lurker-env/src"))
try:
    from lurker_env.common.dependencies import inputs
    from lurker_env.common.macos_fuse import MACFUSE3 as MACFUSE_LIBRARY
    from lurker_env.common.macos_fuse import (
        macfuse_sdk_package,
        require_build_library,
    )
finally:
    sys.path.pop(0)

RELEASE = inputs("macos-filesystems", ROOT)
LKL = RELEASE["lkl"]
LKL_COMMIT = LKL["commit"]
LKL_TREE = LKL["tree"]
RELEASE_BASES = LKL["pre_patch_sha256"]
KERNEL_EXPORTS = {
    "_lkl_cleanup", "_lkl_cpu_change_owner", "_lkl_cpu_get", "_lkl_cpu_init",
    "_lkl_cpu_put", "_lkl_cpu_shutdown", "_lkl_cpu_try_run_irq", "_lkl_cpu_wait_shutdown",
    "_lkl_get_free_irq", "_lkl_init", "_lkl_is_running", "_lkl_ops", "_lkl_put_irq",
    "_lkl_start_kernel", "_lkl_sys_halt", "_lkl_syscall", "_lkl_trigger_irq",
    "___vmalloc_noprof", "_blake2s_compress_generic", "_init_thread_info", "_jiffies_64",
}


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def macfuse_prefix(output: Path, run) -> Path:
    """Use matching native headers and library without installing the cask."""
    package = macfuse_sdk_package()
    if package is None:
        return MACFUSE_LIBRARY.parent.parent
    sdk = RELEASE["macfuse_sdk"]
    copy = output / "macfuse.pkg"
    shutil.copyfile(package, copy)
    if sha256(copy) != sdk["pkg_sha256"]:
        raise ValueError(f"Unexpected macFUSE installer digest for {package}")
    expanded = output / "macfuse-sdk"
    run(["/usr/sbin/pkgutil", "--expand-full", str(copy), str(expanded)], "macfuse-sdk")
    prefix = expanded / "Core.pkg/Payload/usr/local"
    library = prefix / "lib" / MACFUSE_LIBRARY.name
    if library.is_symlink() or sha256(library) != sdk["library_sha256"]:
        raise ValueError(f"Unexpected native macFUSE library in {package}")
    return prefix


def kernel_exports(symbols: str) -> set[str]:
    """Require the combined kernel object, not the native host archive members."""
    found = False
    result = set()
    for line in symbols.splitlines():
        if line.endswith(":"):
            found = line.endswith("(vmlinux_macho.o):")
        elif found and line.split():
            result.add(line.split()[-1])
    return result


def release_provenance(source: Path, library: Path, include: Path,
                       path: Path, expected_sha256: str) -> dict:
    """Bind an archive-source build to explicit reviewed release inputs.

    This is input consistency, not administrator trust or runtime admission.
    Hash actual directories instead of following paths supplied by the JSON.
    """
    if sha256(path) != expected_sha256:
        raise ValueError("Source provenance differs from the explicitly reviewed hash")
    value = json.loads(path.read_text())
    if (value.get("lkl_commit") != LKL_COMMIT or
            value.get("verified_git_tree") != LKL_TREE or
            value.get("unchanged_profile") is not True or
            value.get("library_sha256") != sha256(library) or
            value.get("pre_patch_sha256") != RELEASE_BASES):
        raise ValueError("Expected the published release profile and reviewed library")
    actual = {str(p.relative_to(include)): sha256(p)
              for p in sorted(include.rglob("*")) if p.is_file()}
    if value.get("headers") != actual:
        raise ValueError("Exported headers differ from the reviewed library inputs")
    profile = source / "tools/lkl/darwin/profile"
    actual = {str(p.relative_to(profile)): sha256(p)
              for p in sorted(profile.rglob("*")) if p.is_file()}
    if not actual or value.get("profile") != actual:
        raise ValueError("Released source profile differs from its frozen inputs")
    actual = {name: sha256(source / name) for name in RELEASE_BASES}
    if value.get("post_patch_sha256") != actual:
        raise ValueError("Reviewed host/link build sources changed after the library build")
    return value


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lkl-source", type=Path, required=True)
    parser.add_argument("--library", type=Path, required=True)
    parser.add_argument("--library-sha256", required=True)
    parser.add_argument("--include-dir", type=Path, required=True)
    parser.add_argument("--source-provenance", type=Path)
    parser.add_argument("--source-provenance-sha256")
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    if platform.system() != "Darwin" or platform.machine() != "arm64":
        parser.error("This qualified build entry point requires native Darwin arm64")
    if not os.getuid() or os.geteuid() != os.getuid() or os.getegid() != os.getgid():
        parser.error("Build as the login user; this script has no privileged installation mode")
    source = args.lkl_source.resolve(strict=True)
    library = args.library.resolve(strict=True)
    include = args.include_dir.resolve(strict=True)
    if sha256(library) != args.library_sha256:
        parser.error("The LKL archive differs from the explicitly reviewed input hash")
    if not (include / "lkl.h").is_file() or not (include / "lkl_host.h").is_file():
        parser.error("Expected matching exported LKL headers")
    if bool(args.source_provenance) != bool(args.source_provenance_sha256):
        parser.error("Provide both source provenance path and its reviewed SHA256")
    provenance = None
    if args.source_provenance:
        provenance = release_provenance(source, library, include,
                                        args.source_provenance,
                                        args.source_provenance_sha256)
        revision = provenance["lkl_commit"]
    else:
        revision = subprocess.check_output(
            ["/usr/bin/git", "-C", str(source), "rev-parse", "HEAD"], text=True
        ).strip()
        tree = subprocess.check_output(
            ["/usr/bin/git", "-C", str(source), "rev-parse", "HEAD^{tree}"], text=True
        ).strip()
        if revision != LKL_COMMIT or tree != LKL_TREE:
            parser.error(f"Expected pinned companion LKL {LKL_COMMIT}")
    require_build_library(MACFUSE_LIBRARY)
    patch = ROOT / "lurker/native/macos/lklfuse-darwin.patch"
    flush_patch = ROOT / "lurker/native/macos/lkl-darwin-flush.patch"
    symbols_patch = ROOT / "lurker/native/macos/lkl-darwin-symbols.patch"
    for path in (patch, flush_patch, symbols_patch):
        if sha256(path) != RELEASE["patches"][path.name]:
            parser.error(f"Unexpected filesystem patch: {path.name}")
    output = args.output_dir.resolve()
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    work = output / "source"
    work.mkdir(mode=0o700)
    logs = output / "logs"
    logs.mkdir(mode=0o700)
    manifest = {
        "schema": 1,
        "scope": "Darwin LKL guardian build only",
        "started": time.time(),
        "uid": os.getuid(),
        "gid": os.getgid(),
        "lkl_source": str(source),
        "lkl_commit": revision,
        "source_provenance_sha256": args.source_provenance_sha256,
        "archive": {"path": str(library), "sha256": sha256(library)},
        "patches": {str(p): sha256(p) for p in (patch, flush_patch, symbols_patch)},
        "headers_sha256": {
            str(p.relative_to(include)): sha256(p) for p in sorted(include.rglob("*.h"))
        },
        "commands": [],
        "status": "running",
    }
    receipt = output / "build-manifest.json"

    def save() -> None:
        temporary = receipt.with_suffix(".tmp")
        temporary.write_text(json.dumps(manifest, indent=2) + "\n")
        temporary.replace(receipt)

    def run(command: list[str], label: str, *, cwd: Path = work, env=None) -> str:
        path = logs / f"{label}.log"
        started = time.time()
        with path.open("w") as stream:
            result = subprocess.run(
                command, cwd=cwd, stdout=stream, stderr=subprocess.STDOUT,
                timeout=180, check=False, env=env,
            )
        manifest["commands"].append({
            "argv": command, "cwd": str(cwd), "exit": result.returncode,
            "log": str(path), "log_sha256": sha256(path),
            "started": started, "finished": time.time(),
        })
        save()
        if result.returncode:
            raise RuntimeError(f"{label} failed; see {path}")
        return path.read_text()

    try:
        save()
        manifest["kernel_symbol_closure"] = {}
        for arch in ("arm64", "x86_64"):
            symbols = run(["/usr/bin/nm", "-gU", "-arch", arch, str(library)],
                          "archive-symbols-" + arch)
            exports = kernel_exports(symbols)
            if exports != KERNEL_EXPORTS:
                raise ValueError(f"Kernel/native host symbol boundary differs for {arch}: "
                                 f"{sorted(exports ^ KERNEL_EXPORTS)}")
            manifest["kernel_symbol_closure"][arch] = sorted(exports)
        numstat = run(["/usr/bin/git", "apply", "--numstat", str(patch)], "patch-files")
        files = [line.split("\t")[-1] for line in numstat.splitlines()]
        if files != ["tools/lkl/lklfuse-darwin.c"]:
            raise ValueError("The adapter patch must add only tools/lkl/lklfuse-darwin.c")
        run(["/usr/bin/git", "apply", "--check", str(patch)], "patch-check")
        run(["/usr/bin/git", "apply", str(patch)], "patch-apply")
        if provenance:
            shutil.copy2(args.source_provenance, output / "source-provenance.json")
        guardian_headers = {
            name: ROOT / directory / name for directory, names in (
                ("lurker/native/shared/lkl", ("guardian-protocol.h", "guardian-runtime.h")),
                ("lurker/native/macos", ("lkl-guardian.h", "guardian-service.h", "guardian-client.h",
                                  "lkl-guardian-native.h", "lkl-guardian-worker.h",
                                  "lkl-guardian-launch.h")),
            ) for name in names
        }
        header_dir = work / "tools/lkl"
        if not header_dir.is_dir() or header_dir.is_symlink():
            raise ValueError("Expected the adapter patch to create its source directory")
        manifest["guardian_headers_sha256"] = {}
        for name, original in guardian_headers.items():
            shutil.copy2(original, header_dir / name)
            manifest["guardian_headers_sha256"][name] = sha256(header_dir / name)
        save()
        driver_source = work / "tools/lkl/lklfuse-darwin.c"
        manifest["driver_source_sha256"] = sha256(driver_source)
        prefix = macfuse_prefix(output, run)
        native = prefix / "lib" / MACFUSE_LIBRARY.name
        manifest["macfuse_headers_sha256"] = {
            str(p): sha256(p) for p in sorted((prefix / "include/fuse3").glob("*.h"))
        }
        version_env = None
        if native != MACFUSE_LIBRARY:
            manifest["macfuse_sdk"] = RELEASE["macfuse_sdk"]
            version_env = os.environ | {"DYLD_LIBRARY_PATH": str(native.parent)}
        binary = output / "lklfuse-macfuse"
        run([
            "/usr/bin/xcrun", "clang", "-arch", "arm64", "-mmacosx-version-min=" + LKL["deployment_target"],
            "-O2", "-Wall", "-Wextra", "-Wno-unused-parameter",
            "-Werror=implicit-function-declaration", "-Werror=incompatible-function-pointer-types",
            "-DLKL_HOST_CONFIG_POSIX", "-I" + str(include), "-I" + str(prefix / "include"),
            str(driver_source), str(library), str(native), "-o", str(binary),
        ], "compile")
        manifest["binary"] = {"path": str(binary), "sha256": sha256(binary)}
        manifest["file"] = run(["/usr/bin/file", str(binary)], "file")
        manifest["linkage"] = run(["/usr/bin/otool", "-L", str(binary)], "linkage")
        manifest["undefined_symbols"] = run(["/usr/bin/nm", "-u", str(binary)], "symbols")
        manifest["version"] = run([str(binary), "--version"], "version", env=version_env)
        manifest["macfuse_library"] = {
            "path": str(native), "sha256": sha256(native),
            "linkage": run(["/usr/bin/otool", "-L", str(native)], "macfuse-linkage"),
        }
        manifest["toolchain"] = run(["/usr/bin/xcrun", "clang", "--version"], "clang")
        manifest["sdk"] = run(["/usr/bin/xcrun", "--show-sdk-path"], "sdk")
        if "Mach-O 64-bit executable arm64" not in manifest["file"]:
            raise ValueError("Expected a native arm64 Mach-O executable")
        if str(MACFUSE_LIBRARY) not in manifest["linkage"] or "fuse-t" in manifest["linkage"]:
            raise ValueError("Expected explicit native macFUSE3 dynamic linkage")
        manifest["status"] = "passed-build-only"
    except Exception as error:
        manifest["status"] = "failed"
        manifest["error"] = repr(error)
        raise
    finally:
        manifest["finished"] = time.time()
        save()
    print(json.dumps({"status": manifest["status"], "manifest": str(receipt),
                      "binary": manifest["binary"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
