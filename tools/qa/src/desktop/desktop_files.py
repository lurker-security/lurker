"""S10 uses the installed File forms. Keep credentials and output in the case directory."""

import os
import secrets
import time

from lurker_lab.common.records import atomic_bytes, bounded_regular_file


WORKFLOWS = {
    "file-round-trip": ("private-input", "encrypted-copy", "restored-bytes", "original-files-preserved"),
    "file-credentials": ("private-key-file", "private-age-identity", "key-file-preserved"),
}
SAMPLE = b"Desktop file check\n\x00\xfe\xff" * 57


def private_file(path):
    info = path.lstat()
    if info.st_mode != 0o100600 or info.st_uid != os.getuid() or info.st_nlink != 1:
        raise ValueError("The desktop output must be a private file.")
    data = bounded_regular_file(path, 65536)
    after = path.lstat()
    if after[:7] != info[:7] or after.st_mtime_ns != info.st_mtime_ns:
        raise ValueError("The desktop output changed during the check.")
    return data


def submit(ui, path):
    """Submit once. Wait for publication before leaving the result dialog."""
    if os.path.lexists(path):
        raise ValueError("The desktop destination already exists.")
    ui.click(1004, 780)
    deadline = time.monotonic() + 45
    while not os.path.lexists(path):
        if time.monotonic() >= deadline:
            raise TimeoutError("The desktop did not publish the file.")
        time.sleep(0.1)
    # Publication precedes the completion event on the Slint window thread.
    time.sleep(0.4)
    data = private_file(path)
    ui.dismiss()
    return data


def private_folder(folder):
    if folder.resolve() != folder or folder.parent.lstat().st_uid != os.getuid():
        raise ValueError("The desktop case directory changed.")
    folder.mkdir(mode=0o700)
    if folder.lstat().st_mode != 0o40700 or folder.lstat().st_uid != os.getuid():
        raise ValueError("A private desktop working directory is required.")


def exercise_files(ui, workflow, folder, completed):
    if workflow not in WORKFLOWS or completed:
        raise ValueError("Select one fresh desktop file case.")
    private_folder(folder)

    def check(name, valid):
        if name != WORKFLOWS[workflow][len(completed)] or not valid:
            raise ValueError("The desktop file check failed.")
        completed.append(name)

    if workflow == "file-credentials":
        key, identity = folder / "key.bin", folder / "identity.txt"
        ui.click(80, 289)
        # Generate key file has no method selector. Its only row starts at the top.
        ui.field(222, str(key))
        raw = submit(ui, key)
        check("private-key-file", len(raw) == 32)
        ui.click(80, 327)
        ui.field(297, str(identity))
        secret = submit(ui, identity)
        check("private-age-identity", any(line.startswith(b"AGE-SECRET-KEY-") for line in secret.splitlines()))
        check("key-file-preserved", private_file(key) == raw and set(folder.iterdir()) == {key, identity})
        return

    source, encrypted, restored = folder / "sample", folder / "copy.age", folder / "restored"
    atomic_bytes(source, SAMPLE)
    check("private-input", private_file(source) == SAMPLE)
    password = secrets.token_hex(16)
    for action, first, last in (("encrypt", source, encrypted), ("decrypt", encrypted, restored)):
        if action == "decrypt":
            ui.click(80, 171)
        ui.field(439, str(first))
        ui.field(497, str(last))
        ui.field(555, password)
        if action == "encrypt":
            ui.field(613, password)
            cipher = submit(ui, encrypted)
            check("encrypted-copy", cipher.startswith(b"age-encryption.org/v1\n") and SAMPLE not in cipher)
        else:
            check("restored-bytes", submit(ui, restored) == SAMPLE)
    check("original-files-preserved", private_file(source) == SAMPLE and private_file(encrypted) == cipher
          and set(folder.iterdir()) == {source, encrypted, restored})
