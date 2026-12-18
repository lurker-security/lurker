"""Validate the packaged login-user LUKS provider without executing it."""

from lurker_lab.common.validation import digest, sequence, text


BINARY = "libexec/lurker/backends/lurker-luks"
PROVENANCE = "share/lurker/provenance/luks-userspace.json"
NOTICES = "share/lurker/licenses/luks-userspace/"
NAMES = ("COPYING", "AUTHORS", "COPYING.LGPL")


def verify_luks(manifest, read):
    """Bind one approved native provider and its exact notices to the inventory."""
    files = manifest["files"]
    if ("luks-userspace" not in sequence(manifest["bundled_artifacts"], text, unique=True)
            or files.get(BINARY, {}).get("executable") is not True
            or files.get(PROVENANCE, {}).get("executable") is not False):
        raise ValueError("missing Linux LUKS engine or provenance")
    record = read(PROVENANCE)
    if (type(record.get("schema")) is not int or record["schema"] != 1
            or record["target"] != "x86_64-linux" or record["version"] != "2.8.9" or record["protocol"] != "lurker-luks-1"
            or record["source_archive_sha256"] != "8667085a4f59174928948b501b4a2a68f7f1cce1cfe46170b8f40fa6534742b3"
            or record["signer_fingerprint"] != "2A2918243FDE46648D0686F9D9B0577BD93E98FC"
            or digest(record["binary_sha256"]) != files[BINARY]["sha256"]
            or not isinstance(record["inputs"], dict) or set(record["inputs"]) != {"main.c", "storage.c", "storage.h"}):
        raise ValueError("Linux LUKS engine or reviewed build identity differs")
    digest(record["patch_sha256"])
    for value in record["inputs"].values():
        digest(value)
    licenses = record["license_files"]
    if not isinstance(licenses, dict) or set(licenses) != {"licenses/cryptsetup/" + name for name in NAMES}:
        raise ValueError("Linux LUKS notice inventory differs")
    expected = {NOTICES + name.removeprefix("licenses/"): {"executable": False, "sha256": digest(value)}
                for name, value in licenses.items()}
    if expected != {name: value for name, value in files.items() if name.startswith(NOTICES)}:
        raise ValueError("Linux LUKS notice digest differs")
    native = [entry for entry in manifest["native_dependencies"] if entry["file"] == BINARY]
    if (len(native) != 1 or native[0]["bundled"] is not True or not native[0]["dependencies"]
            or sorted(dep["name"] for dep in native[0]["dependencies"]
                      if dep["name"] != "/lib64/ld-linux-x86-64.so.2") != record["needed"]
            or any(dep["bundled"] is not False or dep["name"].startswith("libcryptsetup")
                   for dep in native[0]["dependencies"])):
        raise ValueError("Linux LUKS engine needs its own native library inventory")
    return {BINARY, PROVENANCE, *expected}
