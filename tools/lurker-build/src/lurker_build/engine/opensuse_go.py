"""Find relocated Go notices owned by the selected openSUSE compiler RPM."""

from pathlib import Path
import re
import shutil
import stat
import subprocess

from lurker_build.common.records import sha256_file

from lurker_build.common.formats.rpm_package import RPM, RPM_DB, RPM_MACROS, RPM_RC


def trusted_path(path):
    path = Path(path)
    for value in [path, *path.parents]:
        info = value.lstat()
        if info.st_uid != 0 or (not stat.S_ISLNK(info.st_mode) and info.st_mode & 0o022):
            raise ValueError(f"unsafe administrator-owned path: {value}")
        if stat.S_ISLNK(info.st_mode):
            trusted_path(value.resolve(strict=True))


def query(argv, environment, source):
    command = subprocess.run(
        argv, cwd=source, env=environment | {"LC_ALL": "C"}, stdin=subprocess.DEVNULL,
        capture_output=True, text=True, timeout=30, check=True,
    )
    if command.stderr or len(command.stdout) > 4096 or len(command.stdout.splitlines()) != 1:
        raise ValueError("Go notice discovery requires exactly one native result")
    return command.stdout.strip()


def opensuse_go_notices(inputs):
    selected = Path(inputs.tools["go"])
    active = shutil.which("go", path=inputs.environment["PATH"])
    if not selected.is_absolute() or not active or not selected.samefile(active):
        raise ValueError("Release PATH does not select the verified Go executable")

    output = query([str(selected), "env", "GOROOT"], inputs.environment, inputs.source)
    goroot = Path(output)
    if not goroot.is_absolute() or str(goroot) != output or ".." in goroot.parts:
        raise ValueError("Selected Go reported an invalid GOROOT")
    if (goroot / "LICENSE").is_file():
        # The release builder already uses the notices in a complete Go distribution.
        return None

    compiler = goroot / "bin/go"
    rpm = [RPM, "--rcfile", RPM_RC, "--macros", RPM_MACROS, "--dbpath", RPM_DB]
    package_command = [*rpm, "-qf", "--qf", "%{NAME}\\t%{VERSION}\\t%{RELEASE}\\t%{ARCH}\\n",
    ]
    for path in (RPM, RPM_RC, RPM_MACROS, RPM_DB, compiler):
        trusted_path(path)
    if not selected.samefile(compiler):
        launcher, alternatives = Path("/usr/bin/go"), Path("/usr/bin/alts")
        trusted_path(launcher)
        trusted_path(alternatives)
        if (not selected.samefile(launcher) or not launcher.samefile(alternatives)
                or query([str(alternatives), "-t", "go"], inputs.environment, inputs.source) != str(compiler)):
            raise ValueError("Selected Go does not resolve to the recorded native compiler")

    def owner(path):
        return query([*package_command, str(path)], inputs.environment, inputs.source)

    package = owner(compiler)
    fields = package.split("\t")
    if len(fields) != 4 or not re.fullmatch(r"go(?:[0-9]+\.[0-9]+)?", fields[0]) or fields[3] != "x86_64":
        raise ValueError("Selected GOROOT does not belong to its native Go RPM")

    listing = subprocess.run([*rpm, "-qlf", str(compiler)],
                             cwd=inputs.source, env=inputs.environment | {"LC_ALL": "C"},
                             stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30, check=True)
    candidates = {path.parent for path in map(Path, listing.stdout.splitlines())
                  if path.name == "LICENSE" and ".." not in path.parts and
                  (path.is_relative_to("/usr/share/doc/packages") or path.is_relative_to("/usr/share/licenses"))}
    if len(candidates) != 1:
        raise ValueError("Cannot identify a unique Go license from the compiler RPM")
    directory, = candidates
    trusted_path(directory)
    files = {}
    for name in ("LICENSE", "PATENTS", "NOTICE", "COPYRIGHT"):
        path = directory / name
        if name != "LICENSE" and not path.exists():
            continue
        trusted_path(path)
        if path.is_symlink() or not path.is_file() or owner(path) != package:
            raise ValueError("Go runtime notice is outside the selected compiler RPM")
        files[name] = sha256_file(path)
    return {"directory": str(directory), "goroot": output, "package": fields, "files": files}
