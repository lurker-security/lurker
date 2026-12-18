#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Run in the private build directory. Read one disposable 4 MiB image then credential bytes."""
import argparse
import fcntl
import os
import resource
import stat
import subprocess
import sys
import tempfile

SIZE = 4 * 1024 * 1024
HEADER_GROUP = 128 * 1024


def check(condition, message):
    if not condition:
        raise SystemExit(message)


def exercise(name, kind, image, secret, operation, expected, *, busy=False):
    fd, path = tempfile.mkstemp(dir=".")
    try:
        other = os.open(path, os.O_RDWR | os.O_NOFOLLOW)
    finally:
        os.unlink(path)
    with os.fdopen(fd, "w+b") as source, os.fdopen(other, "r+b") as contender:
        check(source.fileno() == 3, "Close inherited files before starting the controls")
        source.write(image)
        source.flush()
        if busy:
            fcntl.flock(contender, fcntl.LOCK_EX | fcntl.LOCK_NB)
        run = subprocess.run(
            ["./control", kind, operation], pass_fds=(3,), input=secret,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=60, env={"LANG": "C", "PATH": "/bin:/usr/bin"},
        )
        check(run.returncode == expected and not run.stdout and not run.stderr,
              f"{name} failed (exit {run.returncode}, expected {expected})")
        source.seek(0)
        after = source.read(SIZE + 1)
        if operation != "write" or expected:
            check(after == image, f"{name} modified protected bytes")
        print(f"{name} passed", flush=True)
        return after


def check_lock_budget(kind):
    # Keep the credential pipe open and empty. The worker must refuse before
    # reading even one byte, independent of password versus binary keyfile.
    with tempfile.TemporaryFile(dir=".") as source:
        check(source.fileno() == 3, "Close inherited files before starting the controls")
        source.truncate(SIZE)
        with subprocess.Popen(
            ["./control", kind, "write"], pass_fds=(3,), stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env={"LANG": "C", "PATH": "/bin:/usr/bin"},
            preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_MEMLOCK, (0, 0)),
        ) as child:
            try:
                result = child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                raise SystemExit("Worker did not refuse before credential input") from None
            check(result == 71 and not child.stdout.read() and not child.stderr.read(),
                  "Missing refusal when secure memory is unavailable")
        print("insufficient locked memory passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", choices=["password", "keyfile"])
    kind = parser.parse_args().kind
    here = os.stat(".")
    check(os.getuid() == os.geteuid() == here.st_uid != 0 and stat.S_IMODE(here.st_mode) == 0o700,
          "Use a private login-owned build directory")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    check_lock_budget(kind)
    image = sys.stdin.buffer.read(SIZE)
    limit = 128 if kind == "password" else 1024 * 1024
    key = sys.stdin.buffer.read(limit + 1)
    check(len(image) == SIZE and 0 < len(key) <= limit, "Invalid disposable input")
    exercise("conflicting lock", kind, image, key, "write", 73, busy=True)
    wrong = b"X" if key != b"X" else b"Y"
    exercise("wrong credential", kind, image, wrong, "write", 72)
    for name, offset in (("primary", 0), ("backup", SIZE - HEADER_GROUP)):
        bad = bytearray(image)
        bad[offset] ^= 1
        exercise(f"damaged {name}", kind, bad, key, "write", 72)
    exercise("sticky sync failure", kind, image, key, "fault", 0)
    changed = exercise("sector I/O", kind, image, key, "write", 0)
    check(len(changed) == SIZE and changed != image and
          changed[:HEADER_GROUP] == image[:HEADER_GROUP] and
          changed[-HEADER_GROUP:] == image[-HEADER_GROUP:], "Incorrect ciphertext or header changes")
    exercise("reopen", kind, changed, key, "verify", 0)


if __name__ == "__main__":
    main()
