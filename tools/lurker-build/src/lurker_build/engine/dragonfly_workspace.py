"""Prepare the native observer required by the unprivileged DragonFly Rust tests."""

import os
from pathlib import Path
import platform
import re
import stat

from lurker_build.common.records import sha256_file


def dragonfly_test_argv(case, inputs, cargo):
    if platform.system() != "DragonFly" or os.getuid() == 0 or os.getuid() != os.geteuid():
        raise ValueError("DragonFly source tests require their native login user")

    directory = case.work / "native-test-backends"
    directory.mkdir(mode=0o700)
    source = inputs.source / "lurker/native/folder/gocryptfs/dragonfly/native.c"
    binary = directory / "lurker-dragonfly-native"

    def check(result, ready):
        case.check("native-observer-ready", ready, argv=result["argv"], exit_value=result["exit"],
                   duration_ms=result["duration_ms"], log=result["published_log"])

    if source.resolve() != source or not source.is_file():
        case.block("setup", {"capability": "test.dragonfly-native-observer", "source": str(source),
                             "problem": "frozen native observer source is absent"})
    source_digest = sha256_file(source)
    argv = [inputs.tools["cc"], "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
            str(source), "-o", str(binary)]
    built = case.operation("build-native-observer", argv, inputs.source, inputs.environment, timeout_seconds=120)
    if built["status"] != "completed" or built["exit"] != 0:
        check(built, False)
    try:
        info = binary.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid()
                or info.st_mode & 0o7022 or not info.st_mode & stat.S_IXUSR):
            raise ValueError("compiled observer is not an owned executable")
        binary_digest = sha256_file(binary)
    except (OSError, ValueError) as error:
        case.add_evidence("native-observer-invalid", {"error": str(error)})
        check(built, False)

    version = case.operation("native-observer-version", [str(binary), "--version"], inputs.source,
                             inputs.environment, timeout_seconds=30)
    try:
        with Path(version["log"]).open("rb") as stream:
            output = stream.read(256)
        ready = (version["status"] == "completed" and version["exit"] == 0
                 and re.fullmatch(rb"lurker DragonFly native folder adapter [1-9][0-9]{0,8}\n", output) is not None
                 and sha256_file(binary) == binary_digest and sha256_file(source) == source_digest)
    except OSError:
        ready = False
    case.add_evidence("native-test-observer", {"source": str(source), "source_sha256": source_digest,
                                             "observer": str(binary), "observer_sha256": binary_digest})
    check(version, ready)
    return ["/usr/bin/env", "LURKER_BACKEND_DIR=" + str(directory), *cargo]
