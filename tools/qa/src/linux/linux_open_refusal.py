"""Recover an L03 open that stopped at the first prompt without sending input."""

import inspect

from lurker_lab.common.records import atomic_json, load_json
from ..packages.retained_host import run
from ..schema import digest
from ..storage.storage_prompts import private_image_record
from .linux_cli_source import administrator_cli_source_lease_source, observe_cli_source_lease
from .linux_cryptsetup_policy import native_cryptsetup_tool
from .linux_lease_admission import trusted_process_executable
from .linux_process_ancestry import linux_original_ancestry
from .linux_process_identity import linux_process_identity
from .linux_prompt_refusal import check_terminal


def open_inputs(case, evidence, prepared, job, package):
    bound = evidence("L03", "storage-fixture-2-bind-source-observation")
    claim, state = bound["claim"], bound["state"]
    result = evidence("L03", "open-write-terminal")
    steps = case["steps"]
    resources = [dict(result[role], kind=kind, operation=str(job / "open-write"), reason="protocol")
                 for role, kind in (("guardian", "terminal-guardian"), ("process", "process"))]
    resources.append(dict(kind="installed-storage-fixture", reason="protocol", operation=str(job),
                          transaction=claim["transaction"]))
    binary = "/usr/lib/lurker/bin/lurker"
    if (not case["key"].endswith("/L03/luks/btrfs/inner/file/mixed/cli/passphrase/aes/default")
            or steps[-1]["id"] != "open-write-completed" or steps[-1]["status"] != "FAIL"
            or any(step["status"] != "PASS" for step in steps[:-1])
            or claim != prepared["claim"] | dict(source=claim["source"], profile=claim["profile"])
            or not private_image_record(claim["source"], claim["lock"]["uid"]) or not claim["profile"]
            or state["status"] != "closed" or state["next_phase"] != 0 or state["current_chain"] is not None
            or evidence("L03", "retained-resources")["resources"] != resources
            or result["log"] != str(job / "open-write/observed.log")
            or result["argv"] != [binary, "mount", "--method", "luks2", claim["image"], claim["mountpoint"]]
            or result["status"] != "protocol-error" or result["protocol_error"] != "storage-prompt-source-mismatch"
            or result["exit"] is not None or result["protocol_valid"] is not False or result["prompts"] != 0
            or result["terminal_eof"] is not False or result["retained"] is not True or result["loop_proof_processes"]
            or result["lease_retirement"] != dict(required=True, complete=False, observation=None)):
        raise ValueError("The rejected L03 open differs from its private file or terminal.")
    files = package["files"]
    return bound, dict(open_refusal=result, claim=claim, cli_sha256=digest(files[binary[1:]]["sha256"]),
                       helper_sha256=digest(files[binary[1:] + "-helper"]["sha256"]))


def blocked_reader(request):
    import os
    from pathlib import Path
    import re

    claim, result = request["claim"], request["open_refusal"]
    owner = claim["lock"]
    client = linux_process_identity(result["process"]["pid"])
    guardian = linux_process_identity(result["guardian"]["pid"])
    for role, observed in (("process", client), ("guardian", guardian)):
        if (observed["uids"] != [owner["uid"]] * 4 or observed["boot"] != owner["boot"]
                or result[role]["signature"] != f"linux:{observed['boot']}:{observed['start_ticks']}"
                or observed["state"] != "S"):
            raise ValueError("The original terminal process changed.")
    proc = Path("/proc") / str(client["pid"])
    argv = b"".join(os.fsencode(s) + b"\0" for s in result["argv"])
    if client["ppid"] != guardian["pid"] or (proc / "cmdline").read_bytes() != argv or result["prompts"] != 0:
        raise ValueError("The original CLI changed.")
    proof = observe_cli_source_lease(dict(schema=1, lock=owner, image=claim["image"], expected_image=claim["source"],
                                         client=client, cli_sha256=request["cli_sha256"],
                                         helper_sha256=request["helper_sha256"], watcher=None))
    tool = native_cryptsetup_tool()
    sudo = Path("/usr/bin/sudo").resolve(strict=True)
    readers = []
    parents = [proc]
    for _ in range(3):
        children = []
        for parent in parents:
            for pid in (parent / "task" / parent.name / "children").read_text().split():
                node = Path("/proc") / pid
                exe = os.readlink(node / "exe")
                if exe == str(sudo):
                    children.append(node)
                elif exe == tool["path"]:
                    readers.append(node)
        parents = children
    if len(readers) != 1:
        raise ValueError("The CLI requires one native password reader.")
    reader = readers[0]
    crypto = linux_process_identity(int(reader.name))
    trusted_process_executable(crypto["pid"], tool["path"], tool["sha256"])
    linux_original_ancestry(crypto, client, owner["uid"])
    args = (reader / "cmdline").read_bytes().split(b"\0")
    if (crypto["uids"] != [0] * 4 or crypto["state"] != "S" or len(args) != 8 or args[-1]
            or args[:6] != [os.fsencode(tool["path"]), b"open", b"--type", b"luks2", b"--disable-external-tokens",
                           os.fsencode(proof["loop"])] or not re.fullmatch(rb"lurker_image_[0-9a-f]{12}", args[6])
            or os.path.lexists("/dev/mapper/" + args[6].decode("ascii"))):
        raise ValueError("The native reader differs from the unsubmitted L03 open.")
    check_terminal(reader, reader)
    return crypto


def interrupt_reader(request):
    import os
    import signal

    original = blocked_reader(request)
    descriptor = os.pidfd_open(original["pid"])
    try:
        if blocked_reader(request) != original:
            raise ValueError("The password reader changed before cancellation.")
        signal.pidfd_send_signal(descriptor, signal.SIGINT)
        return dict(pid=original["pid"], start_ticks=original["start_ticks"])
    finally:
        os.close(descriptor)


def reader_program(*, inspect_only=False):
    source = administrator_cli_source_lease_source().rsplit("\ntry:\n raw=", 1)[0]
    functions = (native_cryptsetup_tool, linux_original_ancestry, check_terminal, blocked_reader)
    if not inspect_only:
        functions += (interrupt_reader,)
    return (source + "\n" + "\n".join(inspect.getsource(f) for f in functions)
            + f"\nprint(json.dumps({functions[-1].__name__}(json.load(sys.stdin))))")


def terminal_end(request):
    import json
    import os
    from pathlib import Path
    import time

    result = request["open_refusal"]
    folder = Path(result["log"]).parent
    if folder.resolve(strict=True) != folder or folder.lstat().st_uid != os.getuid():
        raise ValueError("The terminal directory changed.")
    for _ in range(200):
        path = folder / "eventual.json"
        if path.is_file() and not any(Path("/proc", str(result[k]["pid"])).exists() for k in ("process", "guardian")):
            info = path.lstat()
            if info.st_mode != 0o100600 or info.st_uid != os.getuid() or info.st_nlink != 1 or info.st_size > 4096:
                raise ValueError("The completion record changed.")
            end = json.loads(path.read_bytes())
            if end["process"] != result["process"] or type(end["exit"]) is not int or end["exit"] == 0:
                raise ValueError("The rejected open is unresolved.")
            return end
        time.sleep(0.1)
    raise ValueError("The original terminal is still active.")


def release_open(target, python, request, fixture, expected, observed):
    marker = target.output / "cancelled-open.json"
    if observed == expected:
        if not marker.exists():
            proof = run(target, python, reader_program(), request, admin=True)
            atomic_json(marker, proof)
        program = "import json,sys\n" + inspect.getsource(terminal_end) + "\nprint(json.dumps(terminal_end(json.load(sys.stdin))))"
        end = run(target, python, program, request)
        atomic_json(target.output / "open-end.json", end)
        observed = fixture("retire")
    release = observed["state"]["release"]
    if (observed["claim"] != expected["claim"] or observed["state"]["status"] != "retired"
            or release["kernel_loops"] != 0 or release["process_references"] != 0
            or load_json((target.output / "open-end.json").read_bytes())["process"] != request["open_refusal"]["process"]):
        raise ValueError("The L03 open or its original source remains active.")
    atomic_json(target.output / "retired-open.json", observed)
