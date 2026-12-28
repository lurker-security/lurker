#!/usr/bin/env python3
"""Build and stage a complete native Unix package without installing anything.

Uses existing user-selected toolchains. Native storage tests are separate;
this command neither mounts storage nor installs host prerequisites.
"""
import argparse
from contextlib import suppress
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import signal
import shutil
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "tools/lurker-build/src"))
try:
    from lurker_build.common.control import Control
    from lurker_build.common.layout import use_build_defaults
finally:
    sys.path.pop(0)



def stager():
    script = Path(__file__).with_name("stage-unix.py")
    spec = importlib.util.spec_from_file_location("lurker_unix_stager", script)
    module = importlib.util.module_from_spec(spec)
    # Execute the reviewed source directly; loading a generated pyc would also
    # mutate an otherwise immutable deployed snapshot before verification.
    exec(compile(script.read_bytes(), str(script), "exec"), module.__dict__)
    return module


def verify_immutable_source(source, metadata_path=None):
    source.verify_clean_build_source()
    if not source.manifest:
        return
    expected = set(source.manifest["files"])
    allowed_metadata = set()
    if metadata_path:
        metadata = Path(metadata_path).resolve()
        if metadata.is_relative_to(source.root):
            allowed_metadata.add(str(metadata.relative_to(source.root)))
    actual = {str(path.relative_to(source.root)) for path in source.root.rglob("*")
              if path.is_file() or path.is_symlink()}
    if actual - allowed_metadata != expected:
        raise ValueError("deployed source contains unexpected/missing inputs; use a fresh immutable snapshot with build caches outside it")


def verify_userspace_cache(directory, module):
    root = module.safe_root(directory)
    envelope = module.json_file(root / "artifact-manifest.json")
    if envelope.get("schema") != 1 or envelope.get("backend") != "veracrypt-userspace":
        raise ValueError("cached Linux native helpers require a complete userspace artifact envelope")
    if (root / "lurker-fs").exists() or (root / "lklfuse").exists():
        raise ValueError("cached private crypto artifact contains a filesystem driver")
    crypto = module.json_file(root / "userspace-crypto-source.json")
    if crypto.get("contract") != "private-crypto-external-filesystem" or crypto.get("protocol") != "lurker-userspace-4":
        raise ValueError("cached private crypto artifact lacks the external filesystem contract")
    module.verify_platform(envelope)
    module.verify_files(root, envelope["files"])
    actual = {str(path.relative_to(root)) for path, _ in module.entries(root)} - {"artifact-manifest.json"}
    if actual != set(envelope["files"]):
        raise ValueError("cached Linux native helpers contain unmanifested/missing files")


def supplied_artifacts(values, selected, system, module):
    result = {}
    for item in values:
        kind, separator, directory = item.partition("=")
        if not separator or not directory or kind not in module.ARTIFACTS:
            raise ValueError("--backend requires a known KIND=DIRECTORY")
        if kind in result:
            raise ValueError("duplicate backend artifact: " + kind)
        backend = module.ARTIFACTS[kind]
        if not module.artifact_selected(kind, system, selected):
            raise ValueError("artifact supplied for an unselected backend: " + kind)
        if backend == "veracrypt" and kind not in module.VERACRYPT_ARTIFACTS.get(system, set()):
            raise ValueError("VeraCrypt artifact does not match the native OS")
        path = Path(directory).expanduser().absolute()
        if path.is_symlink() or not path.is_dir():
            raise ValueError("backend artifact root must be a real directory")
        result[kind] = str(path)
    if "veracrypt-create" in result and "veracrypt-userspace" in result:
        raise ValueError("userspace VeraCrypt already includes its creator")
    return result


def veracrypt_inputs(system):
    common = ["tools/lurker-build/src/lurker_build/common/dependencies/veracrypt.json",
              "tools/lurker-build/src/lurker_build/common/recipes/veracrypt.py", "lurker/native/shared/veracrypt"]
    if system == "Linux":
        return common + ["tools/lurker-build/src/backends/build-linux-userspace.py", "tools/lurker-build/src/lurker_build/common/linux_sources.py",
                "tools/lurker-build/src/backends/linux_wx.py",
                "tools/lurker-build/src/backends/linux_private_elf.py", "lurker/native/linux/userspace"]
    return common + ["tools/lurker-build/src/backends/build-bsd-backends.py", "lurker/native/shared/bsd-veracrypt"]


def native_key(source, system, prefixes, java_home=None):
    """Changes to native recipes/patches get fresh objects, not stale stamps."""
    digest = hashlib.sha256()
    identity = {"os": system, "release": platform.release(), "architecture": platform.machine(),
                "java_home": str(java_home or ""),
                "environment": {key: os.environ.get(key, "") for key in
                                ("CC", "CXX", "CFLAGS", "CXXFLAGS", "LDFLAGS", "JAVA_HOME", "PKG_CONFIG_PATH", "PKG_CONFIG_LIBDIR", "WX_CONFIG",
                                 "GOOS", "GOARCH", "GOAMD64", "GOARM64", "GOFLAGS", "CGO_ENABLED")}}
    for tool in ("cc", "c++", "go"):
        try:
            probe = subprocess.run([tool, "version" if tool == "go" else "--version"],
                                   capture_output=True, text=True, timeout=10)
            identity[tool] = (probe.returncode, probe.stdout, probe.stderr)
        except FileNotFoundError:
            identity[tool] = None
    if java_home:
        release = Path(java_home) / "release"
        identity["java_release"] = release.read_text() if release.is_file() else None
    digest.update(json.dumps(identity, sort_keys=True).encode())
    if source.manifest:
        names = source.manifest["files"]
    else:
        names = subprocess.check_output(["git", "-C", str(ROOT), "ls-tree", "-r", "--name-only",
                                         source.commit], text=True).splitlines()
    for name in sorted(name for name in names if any(name == prefix or name.startswith(prefix + "/") for prefix in prefixes)):
        contents = source.read(name)
        digest.update(name.encode() + b"\0" + contents)
    return digest.hexdigest()[:24]


def recipe(args, system, selected, artifacts, cache, work, module):
    """Return argv stages; never invoke a shell or execute a storage payload."""
    python = sys.executable
    scripts = Path(__file__).resolve().parents[1]
    source_args = ["--source-root", str(ROOT), "--source-commit", args.source_commit]
    if args.source_manifest:
        source_args += ["--source-manifest", str(args.source_manifest)]
    stages = []
    cargo_target = Path(os.environ.get("CARGO_TARGET_DIR", str(cache / "cargo"))).expanduser().absolute()
    binaries = cargo_target / "release"
    build = ["cargo", "build", "--manifest-path", "lurker/Cargo.toml", "--locked", "--release", "--message-format=json-render-diagnostics",
             "--jobs", str(args.jobs), "--target-dir", str(cargo_target),
             "-p", "lurker-cli", "-p", "lurker-helper"]
    if not args.cli_only:
        build += ["-p", "lurker-desktop"]
    stages.append(("rust-build", build))
    binary_record = work / "rust-binaries.json"
    record = [python, str(scripts / "packaging/stage-unix.py"), "record", *source_args, "--kind", "binaries",
              "--directory", str(binaries), "--output", str(binary_record),
              "--cargo-log", str(work / "rust-build.log")]
    if not args.cli_only:
        record.append("--desktop")
    stages.append(("rust-provenance", record))

    def native(kind, directory, marker, command):
        artifacts[kind] = str(directory)
        if not (directory / marker).is_file():
            stages.append(("build-" + kind, command))

    if system == "Linux" and selected & {"luks", "luks1"} and "luks-userspace" not in artifacts:
        directory = work / "luks-userspace"
        native("luks-userspace", directory, "luks-source.json",
               [python, str(scripts / "backends/build-linux-luks.py"), "--cache", str(cache / "luks-sources"),
                "--output", str(directory / "lurker-luks"), "--jobs", str(args.jobs)])
    if "veracrypt" in selected and system in module.VERACRYPT_ARTIFACTS and not artifacts.keys() & module.VERACRYPT_ARTIFACTS[system]:
        directory = cache / ("veracrypt-" + args.native_keys["veracrypt"]) / "output"
        if system == "Linux":
            if (directory / "userspace-crypto-source.json").is_file():
                stages.insert(0, ("userspace-cache-verification", [python, str(Path(__file__).resolve()),
                                  "--verify-userspace-cache", str(directory)]))
            native("veracrypt-userspace", directory, "userspace-crypto-source.json",
                   [python, str(scripts / "backends/build-linux-userspace.py"), "--crypto-only", "--source-dir", str(directory.parent / "src"),
                    "--wx-cache-dir", str(directory.parent / "wx"), "--tool-cache-dir", str(directory.parent / "tools"),
                    "--output-dir", str(directory), "--jobs", str(args.jobs)])
            envelope = directory / "artifact-manifest.json"
            stages.append(("userspace-provenance", [python, str(scripts / "packaging/stage-unix.py"), "record", *source_args,
                           "--kind", "veracrypt-userspace", "--directory", str(directory),
                           "--output", str(work / "userspace-artifact-manifest.json")]))
            stages.append(("userspace-envelope", [python, str(Path(__file__).resolve()), "--copy-envelope",
                           str(work / "userspace-artifact-manifest.json"), str(envelope)]))
        else:
            native("veracrypt-bsd", directory, "bsd-veracrypt-source.json",
                   [python, str(scripts / "backends/build-bsd-backends.py"), "--source-dir", str(directory.parent / "src"),
                    "--output-dir", str(directory), "--jobs", str(args.jobs)])
    folders = [name for name in ("gocryptfs", "cryfs") if name in selected and name not in artifacts]
    for name in folders:
        directory = cache / ("folders-" + args.native_keys["folders"]) / "output"
        native(name, directory, name + ".json",
               [python, str(scripts / "backends/build-folder-backends.py"), name, "--cache", str(directory.parent / "src"),
                "--output", str(directory), "--jobs", str(args.jobs)])
    if "cryptomator" in selected and "cryptomator" not in artifacts:
        directory = cache / ("cryptomator-" + args.native_keys["cryptomator"]) / "output"
        if not (directory / "manifest.json").is_file() and not args.java_home:
            raise ValueError("--java-home (or JAVA_HOME) is required to build the private Cryptomator runtime")
        command = [python, str(scripts / "backends/build-cryptomator.py"), "--java-home", str(args.java_home),
                   "--maven", args.maven, "--output", str(directory)]
        if system == "FreeBSD":
            command += ["--source-cache", str(directory.parent / "sources")]
        native("cryptomator", directory, "manifest.json", command)
    stage = [python, str(scripts / "packaging/stage-unix.py"), "stage", *source_args, "--binaries", str(binaries),
             "--binary-manifest", str(binary_record), "--output", str(args.output)]
    if module.USERSPACE & artifacts.keys():
        exported = work / "linux-filesystem"
        installed = module.filesystem_delivery.LINUX_PROGRAM.resolve().parent
        stages.insert(0, ("linux-filesystem", [
            python, str(ROOT / "tools/lurker-build/src/backends/build-host-filesystem.py"),
            "--verify-output", str(installed), "--source-dir", str(cache.parents[1] / "downloads"),
            "--release-sources", str(exported)]))
        stage += ["--filesystem-sources", str(exported)]
    if system == "NetBSD":
        providers = work / "netbsd-fuse"
        stages.append(("netbsd-providers", [
            python, str(ROOT / "tools/lurker-build/src/backends/build-netbsd-fuse-prerequisite.py"),
            "--private", "--cache", str(cache / "netbsd-sources"), "--output", str(providers)]))
        stage += ["--netbsd-fuse", str(providers)]
    if not args.cli_only:
        stage.append("--desktop")
    for name in sorted(selected):
        stage += ["--select", name]
    for kind, directory in sorted(artifacts.items()):
        stage += ["--backend", kind + "=" + directory]
    stages.append(("package", stage))
    return stages


def stop_child(process):
    # A live/unreaped direct child reserves this process-group ID. Never signal
    # a saved PID from another invocation or a process already reaped by poll.
    if process is None or process.returncode is not None:
        return
    try:
        os.killpg(process.pid, signal.SIGTERM)
        # Deliver pending TERM even when an operator has stopped the group.
        os.killpg(process.pid, signal.SIGCONT)
        # Keep the leader unreaped until the entire group has stopped. A child
        # compiler can ignore TERM even if its parent exits immediately.
        time.sleep(1)
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    process.wait(timeout=2)


def execute(stages, work, timeout, commit, minimum_free_bytes=0, resource_paths=None):
    result = {"schema": 1, "source_commit": commit, "status": "running", "stages": []}
    progress = os.environ.pop("LURKER_BUILD_PROGRESS", None)
    control = Control(Path(progress).parent) if progress else None
    paths = resource_paths or [work]
    def shortage():
        for path in paths:
            free = shutil.disk_usage(path).free
            if free < minimum_free_bytes:
                return f"{path} needs {minimum_free_bytes} free bytes, {free} available"

    for index, (name, command) in enumerate(stages):
        log = work / (name + ".log")
        started = time.monotonic()
        process = None
        status, diagnostic = "passed", None
        with log.open("xb") as output:
            try:
                deadline = started + timeout
                if control:
                    control.before_command(deadline)
                if diagnostic := shortage():
                    status, code = "resource-stop", 70
                else:
                    # The FreeBSD provider launches a separate session per compiler.
                    # Let that direct parent stop and acknowledge its own child.
                    nested = bool(control and name == "build-cryptomator" and platform.system() == "FreeBSD")
                    environment = os.environ | {"LURKER_BUILD_PROGRESS": progress} if nested else None
                    process = subprocess.Popen(command, cwd=ROOT, stdin=subprocess.DEVNULL, env=environment,
                                               stdout=output, stderr=subprocess.STDOUT, start_new_session=True)
                    if progress:
                        with suppress(OSError, ValueError, IndexError):
                            active = log
                            if name in ("build-cryfs", "build-gocryptfs"):
                                cache = Path(command[command.index("--cache") + 1])
                                active = cache / (name.removeprefix("build-") + ".log")
                            write_json(Path(progress), {
                                "stage": "b04", "command": name, "log": str(active),
                                "detail": "Build · " + name.replace("-", " ") + f" · {index}/{len(stages)} steps complete",
                                "current": index, "total": len(stages)})
                    while True:
                        # This wrapper owns the actual compiler group. Keep the
                        # wrapper awake to enforce deadlines and resource limits.
                        if control:
                            # The worker signals this wrapper on abort. Its SIGTERM
                            # handler cancels the group once, even during a pause.
                            control.update(process, delegate_pause=nested)
                        if diagnostic := shortage():
                            stop_child(process)
                            status, code = "resource-stop", 70
                            break
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            stop_child(process)
                            status, code = "timeout", 124
                            break
                        try:
                            code = process.wait(timeout=min(0.5, remaining))
                            if code:
                                status = "failed"
                            break
                        except subprocess.TimeoutExpired:
                            continue
            except KeyboardInterrupt:
                stop_child(process)
                status, code, diagnostic = "cancelled", 130, "Build interrupted"
            except (OSError, ValueError) as error:
                stop_child(process)
                status, code, diagnostic = "failed", 127, str(error)
            if diagnostic:
                output.write((diagnostic + "\n").encode())
        log_digest = hashlib.sha256()
        with log.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                log_digest.update(chunk)
        stage = {"name": name, "status": status, "exit_code": code,
                 "seconds": round(time.monotonic() - started, 2), "log": str(log),
                 "log_sha256": log_digest.hexdigest()}
        if diagnostic:
            stage["diagnostic"] = diagnostic
        result["stages"].append(stage)
        result["status"] = "cancelled" if code == 130 else ("failed" if code else "running")
        write_json(work / "result.json", result)
        print(json.dumps(stage), flush=True)
        if code:
            return result
    result["status"] = "built"
    write_json(work / "result.json", result)
    return result


def prerequisites(stages, args, system):
    tools = {"cargo"}
    for name, _ in stages:
        if name == "build-luks-userspace":
            tools.update(("cc", "make", "pkg-config", "gpgv", "gpgrt-config", "patch", "strip", "readelf"))
        elif name == "build-veracrypt-userspace":
            tools.update(("gcc", "g++", "make", "pkg-config", "patch", "strip"))
        elif name == "build-veracrypt-bsd":
            tools.update(("gmake", "c++", "pkg-config", "patch"))
        elif name == "netbsd-providers":
            tools.update(("cc", "patch"))
        elif name == "build-gocryptfs":
            tools.update(("git", "go"))
        elif name == "build-cryfs":
            tools.update(("git", "cmake", "pkg-config"))
            if system not in {"FreeBSD", "DragonFly", "NetBSD", "OpenBSD"}:
                tools.add("uv")
        elif name == "build-cryptomator":
            tools.add(args.maven)
            for tool in ("java", "javac", "jlink"):
                path = Path(args.java_home) / "bin" / tool
                if not path.is_file() or not os.access(path, os.X_OK):
                    raise ValueError("missing JDK build prerequisite: " + str(path))
    missing = sorted(tool for tool in tools if not shutil.which(tool))
    if not any(shutil.which(tool) for tool in ("readelf", "llvm-readelf")):
        missing.append("readelf or llvm-readelf")
    if missing:
        raise ValueError("missing build prerequisites (nothing installed): " + ", ".join(missing))


def write_json(path, value):
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(value, indent=2) + "\n")
    temporary.replace(path)


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "--verify-userspace-cache":
        try:
            verify_userspace_cache(Path(sys.argv[2]), stager())
            return 0
        except (ValueError, OSError, KeyError) as error:
            print(json.dumps({"status": "blocked", "error": str(error)}), file=sys.stderr)
            return 2
    # Private argv-only stage used to publish the validated native envelope.
    if len(sys.argv) == 4 and sys.argv[1] == "--copy-envelope":
        source, target = map(Path, sys.argv[2:])
        temporary = target.with_name(target.name + ".tmp-" + str(os.getpid()))
        with temporary.open("xb") as output:
            output.write(source.read_bytes())
        temporary.replace(target)
        return 0
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-commit", required=True)
    parser.add_argument("--source-manifest", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--cache-root", type=Path, default=Path("/opt/srv/build/lurker" if sys.platform == "darwin" else "/srv/build/lurker") / "workspace/cache/lurker/build-unix")
    parser.add_argument("--backend", action="append", default=[], metavar="KIND=DIRECTORY")
    parser.add_argument("--select", action="append", default=[], metavar="BACKEND")
    parser.add_argument("--cli-only", action="store_true", help="Build a CLI-only development package instead of both products")
    parser.add_argument("--java-home", type=Path, default=os.environ.get("JAVA_HOME"))
    parser.add_argument("--maven", default="mvn")
    parser.add_argument("--jobs", type=int, default=2)
    parser.add_argument("--stage-timeout", type=int, default=3600)
    parser.add_argument("--minimum-free-mib", type=int, default=512,
                        help="stop owned build processes before a build filesystem drops below this floor")
    args = parser.parse_args()
    module = stager()
    try:
        system = platform.system()
        if system not in module.SUPPORTED or os.geteuid() == 0:
            raise ValueError("Build natively on Linux or a supported BSD as the login user, without sudo")
        if args.jobs < 1 or args.stage_timeout < 1 or args.minimum_free_mib < 1:
            raise ValueError("worker count, stage timeout and free-space floor must be positive")
        use_build_defaults()
        selected = set(args.select) or {name for name, systems in module.ALLOW.items() if system in systems}
        if any(system not in module.ALLOW.get(name, ()) for name in selected):
            raise ValueError("selected backend is outside the locked scope for this OS")
        source = module.Source(ROOT, args.source_commit, args.source_manifest)
        verify_immutable_source(source, args.source_manifest)
        args.output = args.output.expanduser().absolute()
        if args.output.exists() or args.output.is_symlink():
            raise ValueError("package output must not exist")
        artifacts = supplied_artifacts(args.backend, selected, system, module)
        args.native_keys = {
            "cryptomator": native_key(source, system, ["tools/lurker-build/src/backends/build-cryptomator.py",
                                     "tools/lurker-build/src/lurker_build/common/recipes/cryptomator.py",
                                     "lurker/native/folder/cryptomator"]
                                     + (["tools/lurker-build/src/backends/build-freebsd-cryptomator.py"] if system == "FreeBSD" else []), args.java_home),
        }
        if selected & {"gocryptfs", "cryfs"}:
            args.native_keys["folders"] = native_key(source, system, [
                "tools/lurker-build/src/backends/build-folder-backends.py", "tools/lurker-build/src/backends/linux_private_elf.py",
                "tools/lurker-build/src/lurker_build/common/dependencies/folders.json",
                "tools/lurker-build/src/lurker_build/common/dependencies/veracrypt.json",
                "lurker/native/folder/cryfs", "lurker/native/folder/gocryptfs"])
        if "veracrypt" in selected and system in module.VERACRYPT_ARTIFACTS:
            args.native_keys["veracrypt"] = native_key(source, system, veracrypt_inputs(system))
        cache = args.cache_root.expanduser().absolute() / (system + "-" + platform.machine())
        cache.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = cache.lstat()
        if cache.is_symlink() or info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise ValueError("build cache must be a user-owned directory without group/world write access")
        cache = cache.resolve()
        args.output.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        work = args.output.parent.resolve() / ("run-" + time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + "-" + str(os.getpid()))
        work.mkdir(mode=0o700)
        lock = cache / "build.lock"
        try:
            lock.mkdir(mode=0o700)
        except FileExistsError:
            raise ValueError("another build owns the cache lock; reconcile its live process before removing " + str(lock))
        try:
            (lock / "owner.json").write_text(json.dumps({"pid": os.getpid(), "source_commit": args.source_commit,
                                                        "work": str(work)}) + "\n")
            stages = recipe(args, system, selected, artifacts, cache, work, module)
            prerequisites(stages, args, system)
            cargo_target = Path(os.environ.get("CARGO_TARGET_DIR", str(cache / "cargo"))).expanduser().absolute()
            cargo_target.mkdir(parents=True, exist_ok=True)
            result = execute(stages, work, args.stage_timeout, args.source_commit,
                             minimum_free_bytes=args.minimum_free_mib * 1024 * 1024,
                             resource_paths=[work, cargo_target])
        finally:
            (lock / "owner.json").unlink(missing_ok=True)
            lock.rmdir()
        print(json.dumps({"status": result["status"], "source_commit": args.source_commit,
                          "output": str(args.output), "result": str(work / "result.json")}))
        return 0 if result["status"] == "built" else (130 if result["status"] == "cancelled" else 1)
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        print(json.dumps({"status": "blocked", "error": str(error)}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    # Pass release-worker cancellation to the current isolated build group.
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    sys.exit(main())
