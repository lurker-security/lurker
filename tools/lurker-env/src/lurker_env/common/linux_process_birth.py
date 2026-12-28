"""Read the Linux kernel boot and process birth identities."""


def linux_proc_bytes(pid, name):
    import os
    import platform

    if (
        platform.system() != "Linux"
        or type(pid) is not int
        or not 1 <= pid <= 2147483647
        or name not in {"stat", "status"}
    ):
        raise ValueError("native process read requires one exact PID and fixed metadata field")
    directory = os.open("/proc/" + str(pid), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        descriptor = os.open(
            name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory
        )
    finally:
        os.close(directory)
    try:
        data = bytearray()
        while len(data) <= 16384:
            block = os.read(descriptor, min(4096, 16385 - len(data)))
            if not block:
                break
            data.extend(block)
        if len(data) > 16384:
            raise ValueError("native process metadata exceeds its byte bound")
        return bytes(data)
    finally:
        os.close(descriptor)


def decode_linux_process_stat(raw, pid):
    if type(raw) is not bytes or len(raw) > 16384 or type(pid) is not int or pid <= 0:
        raise ValueError("native process stat has invalid bounded input")
    prefix = str(pid).encode("ascii") + b" ("
    end = raw.rfind(b")")
    if not raw.startswith(prefix) or end < len(prefix):
        raise ValueError("native process stat has a different PID or command boundary")
    values = raw[end + 1 :].split()
    if len(values) < 20 or values[0] not in (
        b"R",
        b"S",
        b"D",
        b"Z",
        b"T",
        b"t",
        b"X",
        b"x",
        b"K",
        b"W",
        b"P",
        b"I",
    ):
        raise ValueError("native process stat has an unknown state or missing birth field")
    fields = {}
    for name, index, minimum in (
        ("ppid", 1, 0),
        ("process_group", 2, 1),
        ("session", 3, 1),
        ("start_ticks", 19, 1),
    ):
        value = values[index]
        if (
            not value.isdigit()
            or len(value) > 20
            or int(value) < minimum
            or str(int(value)).encode() != value
        ):
            raise ValueError("native process stat has malformed identity fields")
        fields[name] = int(value)
    return {"pid": pid, "state": values[0].decode("ascii"), **fields}


def linux_process_boot():
    import uuid
    from pathlib import Path

    with Path("/proc/sys/kernel/random/boot_id").open("rb") as stream:
        raw = stream.read(65)
    try:
        value = raw.decode("ascii").strip()
        valid = len(raw) <= 64 and str(uuid.UUID(value)) == value and uuid.UUID(value).int > 0
    except (UnicodeError, ValueError):
        valid = False
    if not valid:
        raise ValueError("native process observation lacks its canonical boot identity")
    return value


def linux_process_stat(pid):
    return decode_linux_process_stat(linux_proc_bytes(pid, "stat"), pid)
