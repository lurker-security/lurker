"""Read host tools and describe capabilities without provisioning."""

import os
from pathlib import Path
import shutil
import subprocess

from lurker_build.common.records import sha256_file


def tool_search_path(directories):
    """Keep the selected tools first and use the same native fallback order."""
    native = ("/opt/homebrew/bin", "/opt/homebrew/sbin", "/usr/local/bin", "/usr/local/sbin",
              "/usr/pkg/bin", "/usr/pkg/sbin", "/usr/bin", "/bin", "/usr/sbin", "/sbin")
    return os.pathsep.join(dict.fromkeys([*directories, *native]))


def tool_environment(host, profile=None, alias_directory=None):
    home = Path.home()
    directories = [str(Path(path).parent) for path in host.tools.values()]
    if profile:
        # A bootstrap interpreter in /usr/bin must not move all system tools ahead of user SDKs.
        directories = [path for path in directories if path not in ("/usr/bin", "/bin")]
    if alias_directory:
        directories.insert(0, str(alias_directory))
        if profile and profile.get("id") == "netbsd":
            rustc = Path(host.tools.get("rustc", ""))
            if rustc.is_absolute() and rustc.name == "rustc":
                # The NetBSD loader resolves $ORIGIN from the invoked path.
                # Use the toolchain directory before its symlinks for Rust tools.
                directories.insert(0, str(rustc.parent))
    roots = getattr(host, "roots", {})
    if "temp_root" in roots:
        tools = Path(roots["temp_root"]).expanduser().parent / "tools"
        directories.extend([str(tools / "bin"), str(tools / "go/bin")])
    if "CARGO_HOME" in os.environ:
        directories.append(str(Path(os.environ["CARGO_HOME"]) / "bin"))
    directories += [str(home / ".local/bin"), str(home / ".cargo/bin")]
    if profile:
        directories += [str(home) + path[1:] if path.startswith("~/") else path
                        for path in profile.get("tool_search", [])]
    environment = dict(os.environ, PATH=tool_search_path(directories), LC_ALL="C")
    for name in ("JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS", "CLASSPATH"):
        environment.pop(name, None)
    return environment


def resolve_tool(name, host, environment):
    configured = host.tools.get(name)
    if configured:
        return configured if Path(configured).is_file() and os.access(configured, os.X_OK) else None
    path = shutil.which({"maven": "mvn", "python": "python3"}.get(name, name), path=environment["PATH"])
    if name == "readelf" and not path:
        path = shutil.which("llvm-readelf", path=environment["PATH"])
    return path


def capability(name, expected, observed, ready, action=""):
    return {"id": name, "probe": name + "/1", "expected": expected, "observed": observed,
            "status": "ready" if ready else "blocked", "action": "" if ready else action}


def observe(path, arguments, environment):
    record = {"path": path}
    if not path:
        return record
    try:
        result = subprocess.run([path, *arguments], env=environment, capture_output=True, text=True, timeout=30)
        record.update(exit=result.returncode, version=(result.stdout + result.stderr).strip()[:4000])
        if result.returncode == 0:
            record["sha256"] = sha256_file(Path(path).resolve())
    except (OSError, subprocess.TimeoutExpired) as error:
        record["error"] = str(error)
    return record
