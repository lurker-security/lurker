"""Prove that closing a tagged LUKS source leaves its separate control mounted."""

import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

from .linux_cross_mode_control import CrossMode, mount_at
from .linux_process_identity import linux_process_identity


STEPS = (
    "two-fresh-luks2-files",
    "target-tag-open-and-write",
    "control-tag-open-and-write",
    "distinct-native-ownership",
    "target-source-close",
    "control-still-mounted-and-readable",
    "control-source-close",
)


class TaggedSource(CrossMode):
    def __init__(self, binary, sudo, losetup, directory, runtime, tag):
        super().__init__(binary, sudo, losetup, directory, runtime)
        if re.fullmatch(r"l06-[0-9a-f]{16}-(target|control)", tag) is None:
            raise ValueError("invalid private L06 mapping tag")
        self.tag = tag
        self.source = directory / "volume.img"
        self.mounts = {"privileged": directory / "mnt"}
        self.mapper = Path("/dev/mapper") / ("lurker_" + tag)
        self.content = ("Lurker L06 payload for " + tag + "\n").encode("ascii")
        self.timeout_process = None

    def command(self, action, mode, *arguments):
        if mode != "privileged" or action not in {"create", "mount", "unmount"}:
            raise ValueError("L06 admits only its ordinary privileged LUKS operations")
        tag = [] if action == "create" else ["-t", self.tag]
        return [self.binary, action, "--privileged", "--type", "luks", *tag, *map(str, arguments)]

    def execute_product(self, argv):
        process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            return process.wait(timeout=120)
        except subprocess.TimeoutExpired:
            self.retained = True
            try:
                self.timeout_process = linux_process_identity(process.pid)
            except (OSError, ValueError):
                self.timeout_process = {"pid": process.pid, "identity_unavailable": True}
            raise

    def initialize(self):
        info = self.directory.lstat()
        if (os.geteuid() == 0 or os.getuid() != os.geteuid() or not stat.S_ISDIR(info.st_mode)
                or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700
                or any(self.directory.iterdir()) or os.path.lexists(self.mapper)):
            raise ValueError("L06 requires an empty private fixture and a fresh mapping tag")
        with self.key.open("xb") as stream:
            stream.write(os.urandom(32))
        self.mounts["privileged"].mkdir(mode=0o700)
        result = self.execute_product(self.command("create", "privileged", "--filesystem", "ext4",
                                                   "--key-file", self.key, self.source, "0.5"))
        if result != 0:
            return False
        info = self.source.lstat()
        if (info.st_mode != stat.S_IFREG | 0o600 or info.st_uid != os.getuid() or info.st_nlink != 1
                or info.st_size != 512 * 1024**2):
            return False
        with self.source.open("rb") as stream:
            if stream.read(8) != b"LUKS\xba\xbe\x00\x02":
                return False
        self.claim = (info.st_dev, info.st_ino)
        return self.closed()

    def identify(self, mode):
        observed = super().identify(mode)
        mount = mount_at(self.mounts[mode])
        mapper = self.mapper.resolve(strict=True)
        if (mount is None or Path(mount[3]).resolve(strict=True) != mapper
                or (Path("/sys/class/block") / mapper.name / "dm/name").read_text().strip() != self.mapper.name):
            raise ValueError("L06 mount does not use the owned tagged mapper")
        return (*observed, self.mapper.name)

    def open_and_write(self):
        return self.execute_product(self.mount_argv("privileged")) == 0 and self.payload(
            "privileged", write=True, content=self.content)

    def close(self, mode):
        self.identify(mode)
        result = self.execute_product(self.command("unmount", mode, self.source))
        return result == 0 and self.closed()

    def closed(self):
        return not os.path.lexists(self.mapper) and super().closed()

    def cleanup_owned(self):
        if self.retained:
            return False
        if mount_at(self.mounts["privileged"]) is not None:
            return self.close("privileged")
        return not os.path.lexists(self.mapper) and self.safe_fixture_cleanup()


def check(target, control):
    yield target.initialize() and control.initialize()
    yield target.open_and_write()
    yield control.open_and_write()
    first = target.identify("privileged")
    second = control.identify("privileged")
    yield (target.claim != control.claim and first[0] != second[0] and first[1][0] != second[1][0]
           and first[1][1] != second[1][1] and first[2] != second[2])
    yield target.close("privileged")
    yield control.identify("privileged") == second and control.payload("privileged", content=control.content)
    yield control.close("privileged")


def main():
    binary, sudo, losetup, payload, runtime, nonce = sys.argv[1:]
    os.umask(0o077)
    parent = Path(payload)
    directories = [parent / role for role in ("target", "control")]
    for directory in directories:
        directory.mkdir(mode=0o700)
    fixtures = [TaggedSource(binary, sudo, losetup, directory, Path(runtime), "l06-" + nonce + "-" + directory.name)
                for directory in directories]
    facts = {}
    try:
        for name, passed in zip(STEPS, check(*fixtures)):
            facts[name] = passed
            if not passed:
                break
    except (ValueError, TypeError, KeyError, OSError, subprocess.SubprocessError):
        facts[STEPS[len(facts)]] = False
    released = {}
    for fixture in fixtures:
        try:
            released[fixture.tag] = fixture.cleanup_owned()
        except (ValueError, TypeError, KeyError, OSError, subprocess.SubprocessError):
            released[fixture.tag] = False
    print(json.dumps({"facts": facts, "ownership": {fixture.tag: fixture.observations for fixture in fixtures},
                      "timeouts": {fixture.tag: fixture.timeout_process for fixture in fixtures if fixture.timeout_process},
                      "cleanup_allowed": all(released.values())}))
