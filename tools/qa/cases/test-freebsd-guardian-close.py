#!/usr/bin/env python3
"""Observe the installed FreeBSD CLI close through its original guardian."""

import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import runpy
import stat
import struct
import subprocess
from uuid import UUID


CLI = Path("/usr/local/bin/lurker")
COMPONENT = Path("/usr/local/libexec/lurker/filesystems/lklfuse-host-guardian")
REGISTRY = Path("/var/run/lurker-run/0/bsd")
ENGINE = Path("/usr/local/libexec/lurker/backends/lurker-veracrypt-bsd")
MARKER = b"freebsd-lkl-guardian-5"
FRAME = 512
NATIVE_FILESYSTEMS = {"ufs1": "ufs", "ufs2": "ufs", "ext4": "ext2fs", "hammer2": "hammer2",
                      "exfat": "fusefs", "ntfs": "fusefs", "zfs": "zfs"}
VAULT_POOL = r"lurker_[0-9]{1,10}_[0-9]{1,24}_[0-9]{1,20}"
HEADER_REGION = 128 * 1024
VERACRYPT_MANIFEST = Path("/usr/local/share/lurker/provenance/veracrypt-bsd/bsd-veracrypt-source.json")


def protected(path, directory=False):
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise ValueError("guardian test requires a canonical administrator path")
    for entry in (path, *path.parents):
        info = entry.lstat()
        if (entry == Path("/var/run/lurker-run") and path.is_relative_to(entry / "0")
                and info.st_uid == 0 and info.st_mode == stat.S_IFDIR | 0o1777):
            continue
        if info.st_uid != 0 or info.st_mode & 0o022 or stat.S_ISLNK(info.st_mode):
            raise ValueError("guardian test path is writable outside the administrator account")
    if not (path.is_dir() if directory else path.is_file()):
        raise ValueError("guardian test path has an unexpected type")
    return path


@contextlib.contextmanager
def private_record(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_nlink != 1 or not 0 < info.st_size <= 1024**2):
            raise ValueError("guardian evidence is not an original private native record")
        yield stream


def guardian_frame(frame, state):
    if (len(frame) != FRAME or frame[:4] != b"LFG2" or struct.unpack_from(">HHIH", frame, 4) != (2, 32, FRAME, state)
            or any(frame[14:16]) or any(frame[312:]) or not any(frame[40:72])):
        raise ValueError("guardian did not publish the expected v2 state")
    flags, error, required, checks = struct.unpack_from(">IIQQ", frame, 16)
    wait_kind, wait_value, sequence, error_stage, latched_error = struct.unpack_from(">IIQII", frame, 280)
    if (required != 1023 or not sequence or error or latched_error or error_stage or flags & ~127 or checks & ~1023
            or (state == 2 and (wait_kind, wait_value) != (0, 0))
            or (state == 7 and (flags, checks, wait_kind, wait_value) != (127, 1023, 1, 0))):
        raise ValueError("guardian lacks the required error-free native completion proof")
    binding = struct.unpack_from(">13Q", frame, 104)
    provider_kind, filesystem = struct.unpack_from(">II", frame, 208)
    if (provider_kind != 2 or filesystem not in (2, 3) or not all(binding[i] for i in (0, 1, 2, 4, 5, 8, 10, 11, 12))
            or binding[1] == binding[4]):
        raise ValueError("guardian proof lacks the original native provider or processes")
    return {"state": state, "flags": flags, "checks": checks, "wait_kind": wait_kind, "wait_value": wait_value,
            "sequence": sequence, "uid": binding[0], "guardian_pid": binding[1], "worker_pid": binding[4],
            "status": list(binding[7:9]), "provider": list(binding[9:13]), "filesystem": filesystem,
            "native_fsid": list(struct.unpack_from(">2Q", frame, 216)), "component_sha256": frame[248:280].hex()}


def active_session(registry, source, target, backend, physical=None):
    selected = []
    for path in registry.glob("*.json"):
        with private_record(path) as stream:
            record = json.load(stream)
        if record.get("source") == str(source):
            selected.append((path, record))
    if len(selected) != 1:
        raise ValueError("guardian requires one session for the original test fixture")
    path, record = selected[0]
    mounted = record.get("mounted")
    if (record.get("version") != 1 or type(record.get("id")) is not str
            or not re.fullmatch(r"[A-Za-z0-9-]{1,128}", record["id"]) or path.stem != record["id"]
            or record.get("backend") != backend or record.get("physical") != physical
            or not isinstance(mounted, dict) or mounted.get("target") != str(target)):
        raise ValueError("guardian session does not identify the selected source and mount")
    return path, record


def native(argv, *, data=None, timeout=30):
    result = subprocess.run(argv, input=data, capture_output=True, check=False, timeout=timeout,
                            env={"PATH": "/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin",
                                 "LC_ALL": "C", "TZ": "UTC", **{name: os.environ[name] for name in ("SUDO_UID", "SUDO_GID")}})
    if result.returncode != 0 or len(result.stdout) > 1024**2 or len(result.stderr) > 1024**2:
        raise ValueError("an installed FreeBSD guardian command failed")
    return result.stdout


def live_query(component, directory, lease, running):
    saved = lease["running_context"]
    if not isinstance(saved, list) or len(saved) != FRAME or any(type(b) is not int or not 0 <= b < 256 for b in saved):
        raise ValueError("guardian session lacks its original v2 context")
    context = bytes(saved)
    if guardian_frame(context, 2) != running:
        raise ValueError("guardian journal and original status descriptor differ")
    reply = json.loads(native([component, "--rpc-root-bound-v2", directory, "query"], data=context))
    if (reply.get("verified") is not True or reply.get("rpc") != "query" or reply.get("state") != 2
            or reply.get("error") != 0 or reply.get("rpc_uid") != 0 or reply.get("guardian_uid") != 0
            or any(reply.get(name) != running[name] for name in ("uid", "guardian_pid", "worker_pid", "native_fsid"))):
        raise ValueError("original live guardian did not confirm the running mount")


def physical_binding(identity):
    metadata = (f"gpt:{identity['partition_uuid']};disk:{identity['serial']};"
                f"offset:{identity['offset_bytes']};sector:{identity['sector_bytes']}")
    return {"rdev": identity["source_identity"]["rdev"], "bytes": identity["length_bytes"], "metadata_id": metadata}


def veracrypt_device_flush():
    with protected(VERACRYPT_MANIFEST).open("rb") as stream:
        data = stream.read(1024**2 + 1)
    if len(data) > 1024**2:
        raise ValueError("VeraCrypt native manifest exceeds its size bound")
    manifest = json.loads(data)["runtime"]
    if any(type(manifest.get(name)) is not int or manifest[name] != 1
           for name in ("physical_source_protocol", "freebsd_device_flush_protocol")):
        raise ValueError("VeraCrypt requires the native physical source and device-flush protocols")
    return 1


def partition_claim(path, parent, source, backend, filesystem, uid):
    if path != parent / "partition-claim.json":
        raise ValueError("guardian partition requires the claim beside the original observer")
    with private_record(protected(path)) as stream:
        record = json.load(stream)
    if (set(record) != {"uid", "backend", "filesystem", "assignment", "identity"}
            or record["uid"] != uid or record["backend"] != backend or record["filesystem"] != filesystem
            or record["identity"]["source"] != str(source)):
        raise ValueError("guardian partition does not match the assigned login, source and test")
    probe = protected(parent / "test-freebsd-partition-identity.py")
    return record, runpy.run_path(str(probe))["observe"]


def checked_partition(record, observe):
    actual = observe(record["assignment"], record["filesystem"])
    if actual != record["identity"]:
        raise ValueError("the assigned partition changed since the test started")
    return actual


def run_partition_cli(action, binary, source, target, backend, filesystem, uid, record, observe, *, auto_mount=False):
    if auto_mount and action != "mount":
        raise ValueError("automatic discovery is valid only for a checked partition mount")
    if backend == "veracrypt":
        veracrypt_device_flush()
    if action == "create":
        options = ["--filesystem", filesystem, "--force", str(source)]
    elif action == "mount":
        info = target.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or stat.S_IMODE(info.st_mode) != 0o700
                or os.path.ismount(target) or any(target.iterdir())):
            raise ValueError("guardian mount requires the assigned empty private mountpoint")
        options = [str(source), str(target)]
    else:
        raise ValueError("guardian partition wrapper requires create or mount")
    method = [] if auto_mount and backend != "veracrypt" else ["--method", backend]
    arguments = [str(binary), action, *method, "--color=never", *options]
    checked_partition(record, observe)
    os.execv(binary, arguments)


@contextlib.contextmanager
def bound_guardian(source, target, backend, filesystem, uid, partition=None):
    """Hold the status descriptor for the original, live mounted vault."""
    physical = physical_binding(partition) if partition is not None else None
    journal, session = active_session(protected(REGISTRY, directory=True), source, target, backend, physical)
    lease = session["freebsd_guardian"]
    directory = protected(REGISTRY / ("guardian-" + session["id"]), directory=True)
    provider = Path(lease["provider"]["path"])
    if backend == "geli":
        expected = re.escape(str(source) + ".eli") if physical else r"/dev/md[0-9]+\.eli"
    else:
        expected = r"/dev/md[0-9]+"
    if (lease["source"] != str(source) or lease["target"] != str(target) or lease["filesystem"] != filesystem
            or lease["payload_uid"] != uid or lease["directory"] != str(directory) or lease["component"] != str(COMPONENT)
            or not re.fullmatch(expected, str(provider)) or session["mapped"] != str(provider)):
        raise ValueError("guardian lease lost its test source, filesystem or provider")
    backing = provider.with_suffix("")
    if backend == "geli" and (session.get("backing") != str(backing) or not stat.S_ISCHR(backing.lstat().st_mode)):
        raise ValueError("guardian test lost GELI's original backing")
    component = protected(COMPONENT.resolve(strict=True))
    with component.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    if digest != lease["component_sha256"] or native([component, "--freebsd-guardian-version"]).strip() != MARKER:
        raise ValueError("guardian differs from the live marker-5 lease")
    source_info, provider_info = source.lstat(), provider.lstat()
    if physical:
        identity = {"device": source_info.st_dev, "inode": source_info.st_ino, "rdev": source_info.st_rdev}
        binding = hashlib.sha256(json.dumps(physical, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()
        if identity != partition["source_identity"] or lease.get("physical_binding") != binding:
            raise ValueError("guardian lease does not bind the original GPT partition")
    if (session["identity"] != {"dev": source_info.st_dev, "ino": source_info.st_ino}
            or not stat.S_ISCHR(provider_info.st_mode) or provider_info.st_uid != 0 or provider_info.st_mode & 0o022):
        raise ValueError("guardian close requires the exact original source and mapped provider")
    with private_record(directory / "status") as status:
        info = os.fstat(status.fileno())
        frame = os.pread(status.fileno(), FRAME + 1, 0)
        running = guardian_frame(frame, 2)
        fsid = list(struct.pack("=II", *(word & 0xFFFFFFFF for word in running["native_fsid"])))
        if (running["status"] != [info.st_dev, info.st_ino] or running["uid"] != uid
                or running["provider"] != [provider_info.st_dev, provider_info.st_ino, lease["provider"]["bytes"], provider_info.st_rdev]
                or running["filesystem"] != (2 if filesystem == "xfs" else 3) or running["component_sha256"] != digest
                or session["mounted"] != {"source": str(provider), "target": str(target), "fsid": fsid,
                                         "filesystem": "fusefs", "readonly": False}):
            raise ValueError("guardian status does not match the held original mount and provider")
        live_query(component, directory, lease, running)
        yield journal, session, provider, status, frame, running


def close_volume(source, target, backend, filesystem, uid, partition=None):
    with bound_guardian(source, target, backend, filesystem, uid, partition) as binding:
        journal, session, provider, status, frame, running = binding
        output = native([protected(CLI), "unmount", "--method", backend, "--color=never", target], timeout=None)
        terminal_frame = os.pread(status.fileno(), FRAME + 1, 0)
        terminal = guardian_frame(terminal_frame, 7)
        if (terminal["sequence"] <= running["sequence"] or frame[40:72] != terminal_frame[40:72]
                or any(terminal[name] != running[name] for name in ("status", "provider", "uid", "guardian_pid", "worker_pid",
                                                                    "filesystem", "native_fsid", "component_sha256"))
                or b"Closed native BSD container." not in output or os.path.lexists(journal) or os.path.lexists(provider)
                or (backend == "geli" and partition is None and os.path.lexists(provider.with_suffix("")))
                or os.path.ismount(target)):
            raise ValueError("normal installed close did not retire the same guardian and release its provider")
    return {"guardian_protocol": MARKER.decode(), "session": session["id"], "live_running_query": True, "terminal": terminal,
            "provider_released": True, "session_retired": True}


def guardian_superblock(provider, filesystem, expected):
    if filesystem == "xfs":
        offset, magic_at, magic, identifier_at = 0, 0, b"XFSB", 32
    elif filesystem == "btrfs":
        offset, magic_at, magic, identifier_at = 65536, 64, b"_BHRfS_M", 32
    else:
        raise ValueError("guardian test requires its assigned filesystem")
    if expected[2] < offset + 4096:
        raise ValueError("guardian provider does not contain the primary superblock")

    def original(info):
        return (stat.S_ISCHR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022
                and [info.st_dev, info.st_ino, info.st_rdev] == [expected[0], expected[1], expected[3]])

    def read(descriptor):
        packet = os.pread(descriptor, 4096, offset)
        if len(packet) != 4096 or packet[magic_at:magic_at + len(magic)] != magic:
            raise ValueError("guardian provider does not contain the assigned filesystem")
        identifier = UUID(bytes=packet[identifier_at:identifier_at + 16])
        if not identifier.int:
            raise ValueError("guardian filesystem has no UUID")
        return str(identifier)

    descriptor = os.open(provider, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        if not original(os.fstat(descriptor)):
            raise ValueError("guardian provider differs from the live binding")
        identifier = read(descriptor)
        if read(descriptor) != identifier or not original(provider.lstat()):
            raise ValueError("guardian provider or filesystem changed during observation")
        return identifier
    finally:
        os.close(descriptor)


def observe_volume(source, target, backend, filesystem, uid, partition=None):
    with bound_guardian(source, target, backend, filesystem, uid, partition) as binding:
        _, session, provider, status, frame, running = binding
        identifier = guardian_superblock(provider, filesystem, running["provider"])
        if os.pread(status.fileno(), FRAME + 1, 0) != frame:
            raise ValueError("guardian changed during filesystem observation")
        mounted = session["mounted"]
        return {"session": session["id"], "provider": mounted["source"], "mountpoint": mounted["target"],
                "native_filesystem": mounted["filesystem"], "readonly": mounted["readonly"],
                "native_fsid": bytes(mounted["fsid"]).hex(), "filesystem": filesystem, "filesystem_uuid": identifier,
                "component_sha256": running["component_sha256"], "provider_bytes": running["provider"][2]}


def partition_filesystem_header(provider, original, start, stop):
    descriptor = os.open(provider, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        held = os.fstat(descriptor)
        if not os.path.samestat(held, original) or held.st_rdev != original.st_rdev:
            raise ValueError("aligned read lost the original filesystem provider")
        first = os.pread(descriptor, 4096, 0)
        second = os.pread(descriptor, 4096, 0)
        after = provider.lstat()
        if (len(first) != 4096 or len(second) != 4096 or first[start:stop] != second[start:stop]
                or not os.path.samestat(held, after) or held.st_rdev != after.st_rdev):
            raise ValueError("filesystem header or provider changed during observation")
        return first[start:stop].hex()
    finally:
        os.close(descriptor)


def native_partition_filesystem(filesystem, provider, target, mount_source, device):
    if filesystem in ("ufs1", "ufs2"):
        return {"superblock": native(["/sbin/dumpfs", "-s", str(provider)]).decode("utf-8")}
    if filesystem == "ext4":
        return {"header": partition_filesystem_header(provider, device, 1024, 2048)}
    if filesystem == "hammer2":
        signature = partition_filesystem_header(provider, device, 0, 8)
        tool = [protected(Path("/usr/local/sbin/hammer2")), "-s", target]
        identities = {command: native([*tool, command, "DATA"]).decode("utf-8") for command in ("pfs-fsid", "pfs-clid")}
        return {"header": signature, **identities}
    if filesystem == "zfs":
        zpool, zfs = protected(Path("/sbin/zpool")), protected(Path("/sbin/zfs"))
        commands = {
            "listing": [zpool, "list", "-H", "-p", "-o", "name,guid,size,health"],
            "topology": [zpool, "status", "-LP"],
            "datasets": [zfs, "list", "-H", "-p", "-r", "-t", "all", "-o", "name,guid,mountpoint,mounted"],
            "cache": [zpool, "get", "-H", "-o", "value", "cachefile"],
        }
        facts = {key: native([*argv, mount_source]).decode("utf-8") for key, argv in commands.items()}
        leaves = [fields[0] for line in facts["topology"].splitlines()
                  if (fields := line.split()) and fields[0].startswith("/dev/")]
        if leaves != [str(provider)] or facts["cache"].strip() != "none":
            raise ValueError("native ZFS pool does not have its original decrypted device and cache policy")
        return facts
    if filesystem in ("exfat", "ntfs"):
        return {"header": partition_filesystem_header(provider, device, 0, 512)}
    raise ValueError("unexpected native partition filesystem")


def veracrypt_partition_mapping(source, provider, session, physical):
    proof = session.get("veracrypt_proof")
    if (not isinstance(proof, dict) or proof.get("version") != 3 or proof.get("source") != str(source)
            or proof.get("physical") != physical or proof.get("mapped") != str(provider)
            or {"dev": proof.get("source_dev"), "ino": proof.get("source_ino")} != session.get("identity")):
        raise ValueError("VeraCrypt recovery proof does not identify the original assigned partition")
    auxiliary = proof.get("auxiliary")
    if (not isinstance(auxiliary, dict) or not isinstance(auxiliary.get("target"), str)
            or re.fullmatch(r"/tmp/\.veracrypt_aux_mnt-[a-f0-9]{32}", auxiliary["target"]) is None
            or auxiliary.get("filesystem") != "fusefs" or auxiliary.get("readonly") is not False):
        raise ValueError("VeraCrypt auxiliary mount is not an original native generation")
    rows = [line.split() for line in native(["/sbin/mount", "-p"]).decode("utf-8").splitlines()]
    matched = [row for row in rows if len(row) >= 2 and row[1] == auxiliary["target"]]
    if (len(matched) != 1 or len(matched[0]) != 6 or matched[0][:3] != [auxiliary["source"], auxiliary["target"], "fusefs"]
            or set(matched[0][3].split(",")) & {"ro", "rw"} != {"rw"}):
        raise ValueError("VeraCrypt auxiliary mount changed its private native binding")
    directory = Path(auxiliary["target"])
    vnode = directory / "volume"
    root, image = directory.lstat(), vnode.lstat()
    if (not stat.S_ISDIR(root.st_mode) or not stat.S_ISREG(image.st_mode) or image.st_nlink != 1
            or any(info.st_uid != 0 or info.st_mode & 0o077 for info in (root, image))
            or (image.st_dev, image.st_ino) != (proof.get("backing_dev"), proof.get("backing_ino"))
            or image.st_size != physical["bytes"] - 2 * HEADER_REGION):
        raise ValueError("VeraCrypt auxiliary volume lost its original vnode or extent")
    listing = native([protected(ENGINE), "--text", "--list", "--verbose", str(source)]).decode("utf-8")
    for name, expected in (("Volume", str(source)), ("Virtual Device", str(provider)), ("Lurker Auxiliary Directory", str(directory))):
        matches = [line.removeprefix(name + ": ") for line in listing.splitlines() if line.startswith(name + ": ")]
        if matches != [expected]:
            raise ValueError("VeraCrypt engine does not identify the original partition generation")
    geom = native(["/sbin/geom", "md", "list", provider.name]).decode("utf-8")
    if [line.strip() for line in geom.splitlines() if line.strip().startswith("ident:")] != [f"ident: MD-DEV{image.st_dev}-INO{image.st_ino}"]:
        raise ValueError("native MD device lost its VeraCrypt backing vnode")
    return {'geom': geom, 'engine': listing, 'auxiliary': str(directory),
            'md_backing': {'device': image.st_dev, 'inode': image.st_ino, 'mode': image.st_mode, 'uid': image.st_uid,
                           'gid': image.st_gid, 'links': image.st_nlink, 'bytes': image.st_size}}


def observe_native_partition(source, target, backend, filesystem, partition):
    registry = protected(REGISTRY, directory=True)
    physical = physical_binding(partition)
    journal, session = active_session(registry, source, target, backend, physical)
    provider = Path(session["mapped"])
    expected_provider = re.escape(str(source) + ".eli") if backend == "geli" else r"/dev/md(?:0|[1-9][0-9]{0,7})"
    expected_backing = str(source) if backend == "geli" else None
    if re.fullmatch(expected_provider, str(provider)) is None or session.get("backing") != expected_backing:
        raise ValueError("native session does not own the assigned decrypted provider")
    source_info, device = source.lstat(), provider.lstat()
    mounted = session["mounted"]
    fsid = mounted.get("fsid")
    mount_type = NATIVE_FILESYSTEMS[filesystem]
    mount_source = str(provider) + ("@DATA" if filesystem == "hammer2" else "")
    if filesystem == "zfs":
        mount_source = mounted.get("source")
        if not isinstance(mount_source, str) or re.fullmatch(VAULT_POOL, mount_source) is None:
            raise ValueError("the assigned partition requires its original ZFS pool")
    if (session.get("freebsd_guardian") is not None or session.get("readonly") is not False
            or session.get("identity") != {"dev": source_info.st_dev, "ino": source_info.st_ino}
            or partition["source_identity"] != {"device": source_info.st_dev, "inode": source_info.st_ino, "rdev": source_info.st_rdev}
            or not all(stat.S_ISCHR(node.st_mode) and node.st_uid == 0 and not node.st_mode & 0o022 for node in (source_info, device))
            or not isinstance(fsid, list) or len(fsid) != 8 or not all(type(value) is int and 0 <= value <= 255 for value in fsid)
            or mounted != {"source": mount_source, "target": str(target), "fsid": fsid,
                           "filesystem": mount_type, "readonly": False}):
        raise ValueError("native session does not own the original partition mount")

    def verify_mount():
        rows = [line.split() for line in native(["/sbin/mount", "-p"]).decode("utf-8").splitlines()]
        selected = [row for row in rows if len(row) >= 2 and (row[0] in {str(provider), mount_source} or row[1] == str(target))]
        if (len(selected) != 1 or len(selected[0]) != 6 or selected[0][:3] != [mount_source, str(target), mount_type]
                or set(selected[0][3].split(",")) & {"ro", "rw"} != {"rw"}
                or (mount_type in {"ufs", "ext2fs"} and target.stat().st_dev != device.st_rdev)):
            raise ValueError("native mount is not the original writable partition filesystem")

    verify_mount()
    mapping = ({"geom": native(["/sbin/geom", "eli", "list", provider.name]).decode("utf-8")} if backend == "geli"
               else veracrypt_partition_mapping(source, provider, session, physical))
    facts = native_partition_filesystem(filesystem, provider, target, mount_source, device)
    verify_mount()
    if (active_session(registry, source, target, backend, physical) != (journal, session)
            or not os.path.samestat(source_info, source.lstat()) or not os.path.samestat(device, provider.lstat())):
        raise ValueError("native partition changed during filesystem observation")
    return {"session": session["id"], "provider": str(provider), "mountpoint": str(target), "native_fsid": bytes(fsid).hex(),
            "mount_device": target.stat().st_dev, "mount_source": mount_source, "native_filesystem": mount_type,
            "filesystem_facts": facts, **mapping}


def veracrypt_partition_headers(source, claim, observe):
    partition = checked_partition(claim, observe)
    descriptor = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        original = os.fstat(descriptor)
        if (not stat.S_ISCHR(original.st_mode) or original.st_uid != 0 or original.st_mode & 0o022
                or {"device": original.st_dev, "inode": original.st_ino, "rdev": original.st_rdev} != partition["source_identity"]):
            raise ValueError("VeraCrypt header observation requires the original idle partition")
        digests = {}
        for name, offset in (("primary", 0), ("backup", partition["length_bytes"] - HEADER_REGION)):
            header = os.pread(descriptor, HEADER_REGION, offset)
            if len(header) != HEADER_REGION:
                raise ValueError("VeraCrypt partition header read was incomplete")
            digests[name] = hashlib.sha256(header).hexdigest()
        if not os.path.samestat(original, source.lstat()):
            raise ValueError("VeraCrypt partition changed during the header read")
    finally:
        os.close(descriptor)
    checked_partition(claim, observe)
    return digests


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--target", required=True, type=Path)
    parser.add_argument("--backend", required=True, choices=("geli", "veracrypt"))
    parser.add_argument("--filesystem", required=True, choices=("xfs", "btrfs", *NATIVE_FILESYSTEMS))
    parser.add_argument("--action", choices=("create", "mount", "observe", "unmount", "headers"), default="unmount")
    parser.add_argument("--partition-claim", type=Path)
    parser.add_argument("--auto-mount", action="store_true")
    args = parser.parse_args()
    try:
        uid = int(os.environ["SUDO_UID"])
        if platform.system() != "FreeBSD" or os.geteuid() != 0 or uid <= 0:
            raise ValueError("guardian test requires the assigned FreeBSD login and its noninteractive sudo")
        parent = protected(Path(__file__).resolve().parent, directory=True)
        root = protected(parent / "scratch", directory=True)
        if args.target.resolve(strict=True) != args.target or not args.target.is_relative_to(root):
            raise ValueError("guardian target is outside the administrator's test fixture")
        if args.auto_mount and (not args.partition_claim or args.action != "mount"):
            raise ValueError("automatic discovery needs the original partition mount request")
        native_partition = args.filesystem in NATIVE_FILESYSTEMS
        if native_partition and not args.partition_claim:
            raise ValueError("native storage requires the original assigned partition claim")
        if args.action == "headers" and not (native_partition and args.backend == "veracrypt"):
            raise ValueError("header observation requires an assigned native VeraCrypt partition")
        if args.partition_claim:
            claim, observe = partition_claim(args.partition_claim, parent, args.source, args.backend, args.filesystem, uid)
            if args.action in ("create", "mount"):
                run_partition_cli(args.action, protected(CLI), args.source, args.target, args.backend,
                                  args.filesystem, uid, claim, observe, auto_mount=args.auto_mount)
            if native_partition:
                flush = veracrypt_device_flush() if args.backend == "veracrypt" else None
                if args.action == "headers":
                    print(json.dumps(veracrypt_partition_headers(args.source, claim, observe)))
                    return
                proof = observe_native_partition(args.source, args.target, args.backend, args.filesystem, claim["identity"])
                if args.action == "unmount":
                    native([protected(CLI), "unmount", "--method", args.backend, "--color=never", args.target], timeout=90)
                    proof["partition"] = checked_partition(claim, observe)
                    if args.backend == "veracrypt":
                        if os.path.lexists(proof["provider"]) or any(row.split()[1:2] == [proof["auxiliary"]]
                                for row in native(["/sbin/mount", "-p"]).decode("utf-8").splitlines()):
                            raise ValueError("native VeraCrypt provider or auxiliary mount remains after close")
                        proof["device_flush_protocol"] = flush
                    if args.filesystem == "zfs" and proof["mount_source"] in native(
                            [protected(Path("/sbin/zpool")), "list", "-H", "-o", "name"]).decode("utf-8").splitlines():
                        raise ValueError("original native ZFS pool remains imported after close")
                print(json.dumps(proof))
                return
            if args.action == "observe":
                print(json.dumps(observe_volume(args.source, args.target, args.backend, args.filesystem, uid, claim["identity"])))
                return
            flush = veracrypt_device_flush() if args.backend == "veracrypt" else None
            proof = close_volume(args.source, args.target, args.backend, args.filesystem, uid, claim["identity"])
            print(json.dumps(proof | {"partition": checked_partition(claim, observe), "device_flush_protocol": flush}))
            return
        if args.action not in ("observe", "unmount") or args.source.resolve(strict=True) != args.source or not args.source.is_relative_to(root):
            raise ValueError("guardian file close is outside the administrator's test fixture")
        source = args.source.lstat()
        if (args.source.name != "vault.img" or not stat.S_ISREG(source.st_mode) or source.st_nlink != 1
                or source.st_uid != uid or stat.S_IMODE(source.st_mode) != 0o600):
            raise ValueError("guardian test requires the caller's private regular file")
        action = observe_volume if args.action == "observe" else close_volume
        print(json.dumps(action(args.source, args.target, args.backend, args.filesystem, uid)))
    except (KeyError, OSError, TypeError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, str(error) + "\n")


if __name__ == "__main__":
    main()
