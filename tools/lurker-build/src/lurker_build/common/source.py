"""Transfer an exact Git revision and preserve the developer's existing checkout."""

import os
import hashlib
from pathlib import Path
import stat
import subprocess
import tempfile
import zipfile

from .records import json_bytes, sha256_file
from .validation import seconds_left


SOURCE_REF = "refs/heads/lurker-source"


def git(repo, *args, executable="git", deadline=None):
    return subprocess.check_output([executable, "--no-optional-locks", "-C", str(repo), *args],
                                   text=True, timeout=seconds_left(deadline)).strip()


def coordinator_git(repo, *args):
    """Keep Git prompts, progress and diagnostics out of the interactive terminals."""
    result = subprocess.run(["git", "--no-optional-locks", "-C", str(repo), *args],
                            env=os.environ | {"GIT_TERMINAL_PROMPT": "0"},
                            stdin=subprocess.DEVNULL, capture_output=True)
    if result.returncode:
        detail = result.stderr.decode(errors="replace").strip()
        raise ValueError(detail[:1024] or f"Git {args[0]} failed")
    return result.stdout


def bundle_source(repo, revision, destination):
    repo = Path(repo).resolve()
    try:
        commit = coordinator_git(repo, "rev-parse", "--verify", "--end-of-options", revision + "^{commit}").decode().strip()
    except ValueError as error:
        raise ValueError(f"Cannot resolve the Git revision in {repo}. {error}") from error
    tree = coordinator_git(repo, "rev-parse", commit + "^{tree}").decode().strip()
    destination = Path(destination).resolve()
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="lurker-bundle-", dir=destination.parent) as directory:
        coordinator_git(repo, "init", "--bare", "--quiet", directory)
        coordinator_git(directory, "fetch", "--quiet", "--no-tags", str(repo), commit + ":" + SOURCE_REF)
        coordinator_git(directory, "bundle", "create", str(destination), SOURCE_REF)
    return {"commit": commit, "tree": tree, "ref": SOURCE_REF,
            "sha256": sha256_file(destination), "bytes": destination.stat().st_size}


def worker_tools(identity):
    """Keep UI dependencies, settings and coordinator state off the remote host."""
    selected = {name: stamp for name, stamp in identity["files"].items()
                if name == "__init__.py" or name.startswith(("engine/", "common/"))}
    return identity | {"files": selected}


def local_files(package):
    """Enumerate package files for local tests without requiring a clean commit."""
    for path in package.rglob("*"):
        if path.is_file() and "__pycache__" not in path.parts and path.suffix not in (".pyc", ".pyo"):
            yield path.relative_to(package).as_posix(), path


def package_tools(destination, identity=None):
    """Create a deterministic importable ZIP with only package sources and data."""
    package = Path(__file__).resolve().parents[1]
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    names = identity["files"] if identity else dict(local_files(package))
    with zipfile.ZipFile(destination, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for relative in sorted(names):
            if Path(relative).is_absolute() or ".." in Path(relative).parts:
                raise ValueError("invalid tool inventory path")
            path = package / relative if identity else names[relative]
            if not path.is_file() or "__pycache__" in path.parts or path.suffix in (".pyc", ".pyo"):
                if identity:
                    raise ValueError(f"tool inventory source is missing or excluded: {relative}")
                continue
            data = path.read_bytes()
            if identity and hashlib.sha256(data).hexdigest() != identity["files"][relative]:
                raise ValueError(f"tool source changed after version verification: {relative}")
            info = zipfile.ZipInfo("lurker_build/" + relative, date_time=(2020, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o100644 << 16
            archive.writestr(info, data)
        if identity:
            info = zipfile.ZipInfo("lurker_build/_build.json", date_time=(2020, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o100644 << 16
            archive.writestr(info, json_bytes(identity))
    return {"sha256": sha256_file(destination), "bytes": destination.stat().st_size}


def private_directory(path):
    path = Path(path)
    missing, parent = [], path
    while not parent.exists() and not parent.is_symlink():
        missing.append(parent)
        parent = parent.parent
    for directory in reversed(missing):
        try:
            directory.mkdir(mode=0o700)
        except FileExistsError:
            pass
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError(f"require a login-owned private directory: {directory}")
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError(f"require a login-owned private directory: {path}")
    return path


def observe_checkout(destination, requested_commit=None, git_path="git", *, deadline=None):
    destination = Path(destination)
    if destination.is_symlink():
        raise ValueError("checkout root cannot be a symbolic link")
    if not destination.exists():
        return None
    if not (destination / ".git").is_dir() or (destination / ".git").is_symlink():
        raise ValueError("existing checkout lacks its own Git directory")
    return {
        "path": str(destination), "requested_commit": requested_commit,
        "commit": git(destination, "rev-parse", "HEAD", executable=git_path, deadline=deadline),
        "tree": git(destination, "rev-parse", "HEAD^{tree}", executable=git_path, deadline=deadline),
        "dirty": bool(git(destination, "status", "--porcelain", "--untracked-files=all", executable=git_path, deadline=deadline)),
    }


def checkout_source(bundle, destination, expected, git_path="git", development=False, *, deadline=None):
    bundle = Path(bundle)
    if sha256_file(bundle) != expected["sha256"]:
        raise ValueError("Git bundle digest mismatch")
    destination = Path(destination)
    if destination.is_symlink():
        raise ValueError("checkout root cannot be a symbolic link")
    if destination.exists():
        observed = observe_checkout(destination, expected["commit"], git_path, deadline=deadline)
        if not development and (observed["commit"] != expected["commit"] or observed["tree"] != expected["tree"]
                                or observed["dirty"]):
            raise ValueError("existing qualification checkout differs from the frozen source")
        return observed
    with tempfile.TemporaryDirectory(prefix=".clone-", dir=destination.parent) as directory:
        checkout = Path(directory) / "checkout"
        subprocess.run([git_path, "clone", "--quiet", "--branch", "lurker-source", str(bundle), str(checkout)],
                       check=True, timeout=seconds_left(deadline))
        if not development:
            subprocess.run([git_path, "-C", str(checkout), "checkout", "--quiet", "--detach", expected["commit"]],
                           check=True, timeout=seconds_left(deadline))
        subprocess.run([git_path, "-C", str(checkout), "bundle", "verify", str(bundle)],
                       check=True, capture_output=True, timeout=seconds_left(deadline))
        observed = observe_checkout(checkout, expected["commit"], git_path, deadline=deadline)
        if observed["commit"] != expected["commit"] or observed["tree"] != expected["tree"]:
            raise ValueError("cloned commit or tree differs from the source manifest")
        # The persistent bundle remains the local origin until the developer configures a server.
        os.rename(checkout, destination)
        return observed | {"path": str(destination)}


RECEIVE = r'''
import hashlib, os, pathlib, stat, sys, tempfile
os.umask(0o077)
root = pathlib.Path(sys.argv[1])
root.mkdir(parents=True, mode=0o700, exist_ok=True)
info = root.lstat()
if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
    raise ValueError('unsafe transfer root')
name, expected = sys.argv[2:4]
if '/' in name or name in ('', '.', '..'):
    raise ValueError('unsafe transfer name')
fd, temporary = tempfile.mkstemp(prefix='.receive-', dir=root)
try:
    digest = hashlib.sha256()
    with os.fdopen(fd, 'wb') as output:
        for block in iter(lambda: sys.stdin.buffer.read(1024 * 1024), b''):
            digest.update(block)
            output.write(block)
        output.flush()
        os.fsync(output.fileno())
    if digest.hexdigest() != expected:
        raise ValueError('transfer digest mismatch')
    os.replace(temporary, root / name)
    print(root / name)
finally:
    if os.path.exists(temporary): os.unlink(temporary)
'''


def transfer_file(transport, interpreter, path, remote_root):
    path = Path(path)
    digest = sha256_file(path)
    name = digest + path.suffix
    result = transport.python(interpreter, RECEIVE, [remote_root, name, digest], data=path.read_bytes(), timeout=300)
    return result.stdout.decode().strip()
