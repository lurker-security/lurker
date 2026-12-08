"""Compile the frozen login-user X11 observer with native system libraries."""

from importlib.resources import files
from pathlib import Path

from lurker_lab.common.records import atomic_bytes, sha256_file
from lurker_lab.common.source import private_directory


def compile_x11_probe(root, compiler, query):
    root = private_directory(root)
    source, binary = root / "x11-probe.c", root / "x11-probe"
    if source.exists() or binary.exists():
        raise ValueError("X11 observer build already exists")
    atomic_bytes(source, files("lurker_lab").joinpath("_assets/x11-probe.c").read_bytes())
    argv = [compiler, "-std=c99", "-O2", "-Wall", "-Wextra", "-Werror", str(source), "-o", str(binary)]
    for prefix in ("/usr/X11R7", "/usr/X11R6", "/usr/local", "/usr/pkg"):
        if (Path(prefix) / "include/X11/Xlib.h").is_file():
            argv.extend(["-I" + prefix + "/include", "-L" + prefix + "/lib", "-Wl,-rpath," + prefix + "/lib"])
    result = query(argv + ["-lX11"])
    if result["exit"] != 0 or not binary.is_file():
        raise ValueError("native X11 observer compilation failed")
    return {"path": str(binary), "sha256": sha256_file(binary), "source_sha256": sha256_file(source)}
