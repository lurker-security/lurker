"""Run L01 header controls on one newly allocated regular file."""

import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys


STEPS = (
    "native-header-created",
    "initial-slot-listed",
    "add-second-slot",
    "both-slots-authenticate",
    "occupied-slot-preserved",
    "wrong-survivor-preserved",
    "removed-slot-credential-refused",
    "remove-original-slot",
    "survivor-authenticates",
    "last-slot-preserved",
    "cipher-and-kdf-preserved",
    "payload-region-preserved",
)
FIXTURE_BYTES = 40 * 1024**2


def digest_file(path, offset=0):
    with path.open("rb") as stream:
        stream.seek(offset)
        return hashlib.file_digest(stream, "sha256").hexdigest()


def native_dump(cryptsetup, image):
    result = run([cryptsetup, "luksDump", "--dump-json-metadata", str(image)])
    if result.returncode != 0:
        raise ValueError("native LUKS2 metadata is unavailable")
    data = json.loads(result.stdout)
    segment = data["segments"]["0"]
    slots = {
        int(slot): {key: value for key, value in record["kdf"].items() if key != "salt"}
        for slot, record in data["keyslots"].items()
    }
    return (segment["encryption"], int(segment["offset"]), segment["sector_size"]), slots


def run(argv):
    return subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=90, check=False)


def check_headers(cli, cryptsetup, directory):
    """Return only fixed assertion facts. Keep key material and native output private."""
    info = directory.lstat()
    if (os.geteuid() == 0 or os.getuid() != os.geteuid() or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700 or any(directory.iterdir())):
        raise ValueError("keyslot controls require an empty, login-owned private directory")
    image, original, survivor, wrong = (directory / name for name in ("volume.img", "original.key", "survivor.key", "wrong.key"))
    for key in (original, survivor, wrong):
        with key.open("xb") as stream:
            stream.write(os.urandom(32))
    with image.open("xb") as stream:
        stream.truncate(FIXTURE_BYTES)
        stream.seek(FIXTURE_BYTES - 4096)
        stream.write(b"Lurker L01 fixed raw payload-region control\n")
    identity = image.stat()

    def same_image():
        current = image.lstat()
        return (current.st_dev, current.st_ino, current.st_size, current.st_uid, current.st_mode, current.st_nlink) == (
            identity.st_dev, identity.st_ino, FIXTURE_BYTES, os.getuid(), stat.S_IFREG | 0o600, 1)

    def product(action, *arguments):
        if not same_image():
            raise ValueError("L01 volume identity changed")
        return run([cli, action, "--color=never", str(image), *map(str, arguments)])

    def listed(*slots):
        result = product("metadataDump", "--json")
        if result.returncode != 0:
            return False
        details = json.loads(result.stdout)
        return (details["method"] == "luks2" and
                [row["id"] for row in details["keyslots"] if row["state"] == "active"] == list(slots))

    def authenticate(slot, key, expected_exit=0):
        if not same_image():
            raise ValueError("L01 volume identity changed")
        result = run([cryptsetup, "open", "--test-passphrase", "--key-slot", str(slot), "--key-file", str(key), str(image)])
        return result.returncode == expected_exit

    def refused(action, arguments, diagnostic=None):
        before = digest_file(image)
        result = product(action, *arguments)
        return (result.returncode > 0 and (diagnostic is None or diagnostic in result.stderr)
                and same_image() and digest_file(image) == before)

    kdf = ["--pbkdf", "argon2id", "--pbkdf-force-iterations", "4", "--pbkdf-memory", "32768",
           "--pbkdf-parallel", "1"]
    formatted = run([cryptsetup, "luksFormat", "--batch-mode", "--type", "luks2", "--cipher", "aes-xts-plain64",
                     "--key-size", "512", "--key-file", str(original), *kdf, str(image)])
    yield formatted.returncode == 0 and same_image()
    profile, initial_slots = native_dump(cryptsetup, image)
    yield initial_slots.keys() == {0} and listed(0)
    offset = profile[1]
    if not 512 <= offset < FIXTURE_BYTES - 4096:
        raise ValueError("L01 payload region lies outside its disposable image")
    payload = digest_file(image, offset)

    add = ("--new-key-slot", "1", "--key-file", original, "--new-key-file", survivor)
    yield product("addKey", *add).returncode == 0 and listed(0, 1)
    added_profile, added_slots = native_dump(cryptsetup, image)
    yield authenticate(0, original) and authenticate(1, survivor)
    yield refused("addKey", add, b"Selected keyslot is already occupied.")
    yield refused("removeKey", ("--key-slot", "0", "--key-file", wrong))
    yield refused("removeKey", ("--key-slot", "0", "--key-file", original))
    yield product("removeKey", "--key-slot", "0", "--key-file", survivor).returncode == 0 and listed(1)
    yield authenticate(1, survivor) and authenticate(1, original, expected_exit=2)
    yield refused("removeKey", ("--key-slot", "1", "--key-file", survivor), b"Refusing to remove the last usable LUKS keyslot.")
    final_profile, final_slots = native_dump(cryptsetup, image)
    yield (profile == added_profile == final_profile and profile[0] == "aes-xts-plain64"
           and added_slots.keys() == {0, 1} and final_slots.keys() == {1}
           and initial_slots[0] == added_slots[0] and final_slots[1] == added_slots[1]
           and all(record["type"] == "argon2id" for record in added_slots.values()))
    yield same_image() and digest_file(image, offset) == payload


def main():
    cli, cryptsetup, directory = sys.argv[1:]
    os.umask(0o077)
    observations = {}
    try:
        for name, passed in zip(STEPS, check_headers(cli, cryptsetup, Path(directory))):
            observations[name] = passed
            if not passed:
                break
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        if len(observations) < len(STEPS):
            observations[STEPS[len(observations)]] = False
    print(json.dumps(observations))


if __name__ == "__main__":
    main()
