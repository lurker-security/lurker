"""Stage approved script siblings from the frozen worker archive."""

import base64
import hashlib
import io
import re
from zipfile import ZipFile

from lurker_lab.common.records import atomic_bytes, bounded_regular_file, json_bytes


def script_bytes(inputs, group, scripts):
    if inputs.tools_archive is None:
        raise ValueError("Campaign requires the frozen suite archive")
    data = bounded_regular_file(inputs.tools_archive, 64 * 1024**2)
    if hashlib.sha256(data).hexdigest() != inputs.tools_sha256:
        raise ValueError("Campaign requires the frozen suite archive")
    with ZipFile(io.BytesIO(data)) as archive:
        for name in scripts:
            entry = archive.getinfo(f"lurker_lab/_assets/{group}/{name}")
            if not 0 < entry.file_size <= 256 * 1024:
                raise ValueError("Campaign script exceeds the asset size bound")
            yield name, archive.read(entry)


def stage_scripts(inputs, directory, group, scripts):
    for name, data in script_bytes(inputs, group, scripts):
        atomic_bytes(directory / name, data)
    return directory / scripts[0]


_BOOTSTRAP = r"""
import base64, hashlib, json, os, runpy, sys, tempfile
from pathlib import Path
if os.getuid() != 0 or os.geteuid() != 0:
    raise ValueError("The isolated campaign requires the system administrator")
digests = json.loads(sys.argv.pop(1))
packet = json.loads(sys.stdin.buffer.read(2 * 1024**2))
names = APPROVED_FILES
if sorted(packet) != sorted(names) or sorted(digests) != sorted(names):
    raise ValueError("Unexpected campaign inputs")
os.umask(0o077)
with tempfile.TemporaryDirectory(prefix="lurker-campaign-tools-", dir="/tmp") as tmp:
    root = Path(tmp)
    if root.resolve(strict=True) != root or root.stat().st_uid != 0 or root.stat().st_mode & 0o077:
        raise ValueError("Unsafe campaign tools directory")
    for name in names:
        data = base64.b64decode(packet[name], validate=True)
        if not 0 < len(data) <= 256 * 1024 or hashlib.sha256(data).hexdigest() != digests[name]:
            raise ValueError("campaign script digest mismatch")
        with (root / name).open("xb") as script:
            script.write(data)
            os.fchmod(script.fileno(), 0o444)
    # The isolated login worker needs read access to the scripts only.
    root.chmod(0o711)
    os.environ.clear()
    os.environ.update(PATH='/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin:/usr/pkg/sbin:/usr/pkg/bin', LC_ALL='C', HOME=str(root))
    os.chdir('/')
    runpy.run_path(str(root / names[0]), run_name="__main__")
"""


def protected_program(sudo, python, scripts):
    names = tuple(scripts)
    if not names or not all(re.fullmatch(r'[a-z0-9-]+[.]py', name) for name in names):
        raise ValueError('Unsafe campaign script name')
    bootstrap = _BOOTSTRAP.replace('APPROVED_FILES', repr(names))
    digests = {name: hashlib.sha256(data).hexdigest() for name, data in scripts.items()}
    packet = {name: base64.b64encode(data).decode('ascii') for name, data in scripts.items()}
    argv = [sudo, '-n', '--', python, '-I', '-S', '-B', '-c', bootstrap,
            json_bytes(digests).decode('ascii').strip()]
    return argv, json_bytes(packet)
