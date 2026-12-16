"""Create a private FreeBSD DISK provider through the local CTL CAM SIM."""

import os
import secrets
import subprocess
import time
import xml.etree.ElementTree as ET

from lurker_lab.suites.bsd.bsd_reader_admin import bounded_regular_file
from lurker_lab.suites.bundles import load_json
from .freebsd_fstat import freebsd_fstat_empty
from .freebsd_storage_release import require_released_native_sessions
from lurker_lab.suites.linux.linux_guard import save_record
from lurker_lab.suites.packages.pkg_guard import guard_owner, root_path


def idle_ctl(probe):
    read = probe["native_output"]
    ctl = probe["CTL"]
    luns = ET.fromstring(read(ctl, "devlist", "-x"))
    if (luns.tag != "ctllunlist" or len(luns)
            or read("/sbin/sysctl", "-n", "kern.cam.ctl.ha_id", "kern.cam.ctl.ha_link").split() != [b"0", b"0"]):
        raise ValueError("The FreeBSD target has existing LUNs or high availability enabled")
    return probe["local_port"](ET.fromstring(read(ctl, "portlist", "-x")), online=False)


def prepare_disk(directory, claim, probe):
    read = probe["native_output"]
    ctl = probe["CTL"]
    filesystem = claim["filesystem"]
    extent = probe["MIN_BYTES"][filesystem]
    size = extent + 2 * 1024**2
    room = os.statvfs(directory)
    available = room.f_bavail * room.f_frsize
    if available < size:
        return {"status": "blocked", "path": str(directory), "required_bytes": size, "available_bytes": available}
    guard_owner(claim["owner"])
    try:
        root_path(ctl)
        root_path("/usr/bin/mkimg")
        if any(os.path.lexists(path) for path in ("/etc/ctl.conf", "/etc/ctl.conf.d")):
            raise ValueError("The guest has a configured CTL target")
        if not os.path.lexists("/dev/cam/ctl"):
            for key in ("kern.cam.ctl.ha_id", "kern.cam.ctl.ha_peer"):
                configured = subprocess.run(["/bin/kenv", "-q", key], capture_output=True, timeout=10)
                if configured.returncode != 255 or configured.stdout or configured.stderr:
                    raise ValueError("The guest has a configured CTL cluster")
            read("/sbin/kldload", "-n", str(root_path("/boot/kernel/ctl.ko")))
        port = idle_ctl(probe)
    except (OSError, ValueError, ET.ParseError, subprocess.SubprocessError) as error:
        return {"status": "blocked", "probe": "private-cam-sim", "problem": str(error)}

    # Lurker rejects the MD class as a physical parent. Build GPT in a new
    # file before attachment. No partitioning command receives a device path.
    image = directory / "disk.img"
    with image.open("xb") as stream:
        os.fchmod(stream.fileno(), 0o600)
        subprocess.run(["/usr/bin/mkimg", "--capacity", str(size), "-s", "gpt", "-p",
                        f"freebsd-ufs::{extent}:1048576"], stdin=subprocess.DEVNULL,
                       stdout=stream, check=True, timeout=30)
        os.fsync(stream.fileno())
    device, inode, partition = probe["backing_identity"](image, size)
    serial = "LL" + secrets.token_hex(7)[:13]  # CTL serial numbers have at most 15 visible bytes.
    backing = {"path": str(image), "device": device, "inode": inode, "port": port, "lunid": secrets.token_hex(12)}
    assignment = {"kind": "virtual-disk", "transport": "camsim", "serial": serial,
                  "partition_uuid": partition, "bytes": size, "backing": backing}
    save_record(directory / "claim.json", {"request": claim, "assignment": assignment})
    geom = read("/sbin/sysctl", "-b", "kern.geom.confxml")
    if (any(value.encode() in geom for value in (serial, backing["lunid"], partition))
            or idle_ctl(probe) != port or probe["backing_identity"](image, size) != (device, inode, partition)):
        raise ValueError("The private CAM disk cannot claim an exclusive identity")
    guard_owner(claim["owner"])
    read(ctl, "create", "-b", "block", "-l", "0", "-B", "512", "-o", "file=" + str(image),
         "-S", serial, "-d", backing["lunid"])
    guard_owner(claim["owner"])
    probe["verify_backing"](assignment, online=False)
    read(ctl, "port", "-p", port, "-o", "on")
    # CAM discovers a new local target asynchronously.
    for attempt in range(50):
        try:
            identity = probe["observe"](assignment, filesystem)
            break
        except (FileNotFoundError, ValueError):
            if attempt == 49:
                raise
            time.sleep(0.1)
    save_record(directory / "partition.json", identity)
    return {"status": "attached", "assignment": assignment, "partition": identity}


def retire_disk(directory, claim, probe, query):
    record = load_json(bounded_regular_file(root_path(directory / "claim.json", single=True), 16384))
    original = load_json(bounded_regular_file(root_path(directory / "partition.json", single=True), 16384))
    assignment = record["assignment"]
    image, backing = directory / "disk.img", assignment["backing"]
    if (record["request"] != claim or backing["path"] != str(image) or assignment["kind"] != "virtual-disk"
            or probe["observe"](assignment, claim["filesystem"]) != original):
        raise ValueError("The private CAM disk differs from its original transaction")
    read, ctl = probe["native_output"], probe["CTL"]
    nodes = [original[key] for key in ("parent", "source", "pass_node")]
    require_released_native_sessions(*nodes, directory)
    freebsd_fstat_empty([str(image), *nodes], query)
    guard_owner(claim["owner"])
    if probe["observe"](assignment, claim["filesystem"]) != original:
        raise ValueError("The private CAM disk changed before release")
    read(ctl, "port", "-p", backing["port"], "-o", "off")
    for _ in range(50):
        geom = read("/sbin/sysctl", "-b", "kern.geom.confxml")
        if (not any(os.path.lexists(path) for path in nodes)
                and not any(value.encode() in geom for value in (assignment["serial"], assignment["partition_uuid"]))):
            break
        time.sleep(0.1)
    else:
        raise ValueError("The private CAM disk still has device nodes or providers")
    guard_owner(claim["owner"])
    probe["verify_backing"](assignment, online=False)
    read(ctl, "remove", "-b", "block", "-l", "0")
    guard_owner(claim["owner"])
    freebsd_fstat_empty([str(image)], query)
    if (idle_ctl(probe) != backing["port"] or os.fsencode(image) in read("/sbin/mdconfig", "-lv")
            or probe["backing_identity"](image, assignment["bytes"]) != (
                backing["device"], backing["inode"], assignment["partition_uuid"])):
        raise ValueError("The original CAM image is still in use or changed")
    image.unlink()
