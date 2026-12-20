"""Open one owned LUKS filesystem through the installed keyslot lifecycle."""

import json
import os
from pathlib import Path
import stat
import subprocess
import sys

from .linux_cross_mode_control import CrossMode, mount_at
from .linux_process_identity import linux_process_identity


STEPS = (
    "native-file-created",
    "original-key-wrote-mounted-payload",
    "second-key-added-without-open-resources",
    "original-key-reopened-original-payload",
    "second-key-reopened-original-payload",
    "original-key-removed-without-open-resources",
    "removed-key-failed-without-open-resources",
    "survivor-reopened-original-payload",
)
FILE_BYTES = 512 * 1024**2
PAYLOAD = b"Lurker L01 original plaintext payload\n"


class PayloadVolume(CrossMode):
    def __init__(self, binary, sudo, losetup, directory, runtime, backend):
        super().__init__(binary, sudo, losetup, directory, runtime)
        if backend not in {"luks1", "luks"}:
            raise ValueError("L01 payload requires LUKS1 or LUKS2")
        self.backend = backend
        self.source = directory / "volume.img"
        self.survivor = directory / "survivor.key"
        self.mounts = {"privileged": directory / "mnt"}
        self.timed_out = None

    def execute_product(self, *arguments):
        process = subprocess.Popen([self.binary, *map(str, arguments)], stdin=subprocess.DEVNULL,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            return process.wait(timeout=120)
        except subprocess.TimeoutExpired:
            self.retained = True
            try:
                self.timed_out = linux_process_identity(process.pid)
            except (OSError, ValueError):
                self.timed_out = {"pid": process.pid, "identity_unavailable": True}
            raise

    def storage_command(self, action, *arguments):
        return self.execute_product(action, "--method", "luks2" if self.backend == "luks" else self.backend, *arguments)

    def initialize(self):
        info = self.directory.lstat()
        if (os.geteuid() == 0 or os.getuid() != os.geteuid() or info.st_mode != stat.S_IFDIR | 0o700
                or info.st_uid != os.getuid() or any(self.directory.iterdir())):
            raise ValueError("L01 requires an empty, private directory owned by its login user")
        for key in (self.key, self.survivor):
            with key.open("xb") as stream:
                stream.write(os.urandom(32))
        self.mounts["privileged"].mkdir(mode=0o700)
        if self.storage_command("create", "--filesystem", "ext4", "--key-file", self.key, self.source, "--size=512MiB") != 0:
            return False
        info = self.source.lstat()
        if (info.st_mode != stat.S_IFREG | 0o600 or info.st_uid != os.getuid() or info.st_nlink != 1
                or info.st_size != FILE_BYTES):
            return False
        expected = b"\x00\x01" if self.backend == "luks1" else b"\x00\x02"
        with self.source.open("rb") as stream:
            if stream.read(8) != b"LUKS\xba\xbe" + expected:
                return False
        self.claim = info.st_dev, info.st_ino
        return self.closed()

    def original_closed(self):
        info = self.source.lstat()
        return ((info.st_dev, info.st_ino, info.st_size, info.st_uid, info.st_mode, info.st_nlink)
                == (*self.claim, FILE_BYTES, os.getuid(), stat.S_IFREG | 0o600, 1) and self.closed())

    def keyslot(self, action, *arguments):
        return (self.original_closed() and self.execute_product(action, "--color=never", self.source, *arguments) == 0
                and self.original_closed())

    def open_and_close(self, key, *, write=False):
        if not self.original_closed():
            return False
        if self.storage_command("mount", "--key-file", key, self.source, self.mounts["privileged"]) != 0:
            return False
        matches = self.payload("privileged", write=write, content=PAYLOAD)
        closed = self.close("privileged")
        return matches and closed

    def removed_key_refused(self):
        if not self.original_closed():
            return False
        result = self.storage_command("mount", "--key-file", self.key, self.source, self.mounts["privileged"])
        return result > 0 and self.original_closed()

    def close(self, mode):
        self.identify(mode)
        return self.storage_command("unmount", self.mounts[mode]) == 0 and self.original_closed()

    def cleanup_owned(self):
        if self.retained:
            return False
        if mount_at(self.mounts["privileged"]) is not None:
            return self.close("privileged")
        return self.safe_fixture_cleanup()


def check(volume):
    yield volume.initialize()
    yield volume.open_and_close(volume.key, write=True)
    yield volume.keyslot("addKey", "--new-key-slot", 1, "--key-file", volume.key, "--new-key-file", volume.survivor)
    yield volume.open_and_close(volume.key)
    yield volume.open_and_close(volume.survivor)
    yield volume.keyslot("removeKey", "--key-slot", 0, "--key-file", volume.survivor)
    yield volume.removed_key_refused()
    yield volume.open_and_close(volume.survivor)


def main():
    binary, sudo, losetup, payload, runtime, backend = sys.argv[1:]
    os.umask(0o077)
    volume = PayloadVolume(binary, sudo, losetup, Path(payload), Path(runtime), backend)
    observations = {}
    try:
        for name, passed in zip(STEPS, check(volume)):
            observations[name] = passed
            if not passed:
                break
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        observations[STEPS[len(observations)]] = False
    try:
        released = volume.cleanup_owned()
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        released = False
    print(json.dumps({"facts": observations, "ownership": volume.observations,
                      "timeout_process": volume.timed_out, "cleanup_allowed": released}))
