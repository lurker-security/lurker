"""Close a verified file vault after a late helper exit observation."""

from inspect import getsource
import json
import os
from pathlib import Path
import subprocess

from lurker_lab.common.mount_paths import mount_root_metadata, open_mount_directory
from lurker_lab.common.records import atomic_json, sha256_file
from ..packages.retained_host import run
from ..storage.mounted_identity import linux_mount_identity, mount_unescape
from .linux_loop_identity import storage_source_record
from .linux_state import mount_inventory


def late_exit(case, evidence, prepared, job, package):
    previous = evidence("V01", "storage-fixture-6-observe-close-append-observation")
    claim, state = previous["claim"], previous["state"]
    result = evidence("V01", "open-verify-terminal")
    pending, = result["loop_proof_processes"]
    operation = str(job / "open-verify")
    cli = "/usr/lib/lurker/bin/lurker"
    resources = [dict(result[role], kind=kind, operation=operation, reason="protocol")
                 for role, kind in (("guardian", "terminal-guardian"), ("process", "process"))]
    resources.append(dict(pending, kind="native-loop-proof", operation=operation, reason="protocol"))
    resources.append(dict(kind="installed-storage-fixture", operation=str(job),
                          transaction=claim["transaction"], reason="protocol"))
    if (not case["key"].endswith("/V01/luks1/xfs/inner/file/mixed/cli/passphrase/aes/default")
            or case["steps"][-1]["id"] != "open-verify-completed" or any(s["status"] != "PASS" for s in case["steps"][:-1])
            or claim != prepared["claim"] | dict(source=claim["source"], profile=claim["profile"])
            or claim["filesystem"] != {"type": "xfs"} or claim["luks_format"] != "luks1"
            or state["next_phase"] != 2 or state["status"] != "closed" or state["current_chain"] is not None
            or result["argv"] != [cli, "mount", claim["image"], claim["mountpoint"]]
            or result["log"] != str(job / "open-verify/observed.log") or result["exit"] != 0
            or not result["terminal_eof"] or not result["retained"] or result["status"] != "protocol-error"
            or result["protocol_error"] != "storage-lease-release-unavailable"
            or pending["authority"] != "proc-start-ticks" or pending["boot"] != claim["lock"]["boot"]
            or evidence("V01", "retained-resources")["resources"] != resources
            or evidence("B06", "package-probe-observation")["candidate_processes"]):
        raise ValueError("The failed observation does not identify the final CLI open.")
    return previous, dict(late_exit=result, claim=claim, sha256=package["files"][cli[1:]]["sha256"])


def stopped_create(result, claim, resources, job):
    """Match a failed CLI create with one unconfirmed login formatter."""
    pending, = result['loop_proof_processes']
    operation = str(job / 'create')
    expected = [dict(item, kind=kind, reason='protocol', operation=operation) for kind, item in (
        ('terminal-guardian', result['guardian']), ('process', result['process']), ('native-loop-proof', pending))]
    expected.append(dict(kind='installed-storage-fixture', reason='protocol', operation=str(job),
                         transaction=claim['transaction']))
    if (resources != expected or claim['source'] is not None or claim.get('luks_format') or claim.get('filesystem')
            or result['argv'] != ['/usr/lib/lurker/bin/lurker', 'create', claim['image'], '--size=512MiB']
            or result['log'] != str(job / 'create/observed.log') or result['retained'] is not True
            or result['status'] != 'protocol-error' or result['protocol_valid'] is not False
            or result['protocol_error'] != 'incomplete-prompt-sequence' or result['prompts'] != 2
            or result['terminal_eof'] is not True or type(result['exit']) is not int or result['exit'] != 1
            or result['lease_retirement'] != dict(required=True, complete=False, observation=None)
            or pending['role'] != 'format' or pending['original_absence'] != 'unconfirmed'
            or pending['authority'] != 'proc-start-ticks' or pending['boot'] != claim['lock']['boot']):
        raise ValueError('The failed terminal does not identify one stopped formatter')
    return dict(result=result, owner=claim['lock'])


def confirm_terminal_exit(work, terminal):
    """Check the private launch records and original process births without sending signals."""
    from lurker_lab.common.records import bounded_regular_file, load_json
    from lurker_lab.suites.linux.linux_process_identity import linux_original_process_absence
    from lurker_lab.suites.resources import directory_id

    result, owner = terminal['result'], terminal['owner']
    action = Path(result['log']).parent.name
    if action not in ('open-append', 'open-verify', 'create'):
        raise ValueError('Unexpected terminal action')
    folder = work / action
    directory_id(folder)

    def read(name):
        return load_json(bounded_regular_file(folder / (name + '.json'), 1024 * 1024))

    intent = read('intent')
    context = intent['storage_context']
    recorded = read('result')
    if (result['log'] != str(folder / 'observed.log') or intent['managed'] is not True
            or intent['argv'] != result['argv'] or intent['cwd'] != str(work)
            or context['lock'] != owner or context['image'] != result['argv'][-2] or context['action'] != action
            or read('observation') != result or read('child') != result['process'] or read('guardian') != result['guardian']
            or recorded['log'] != str(folder / 'terminal.log') or recorded | dict(argv=intent['argv'], log=result['log']) != result):
        raise ValueError('The original terminal records changed')
    helper, = result['loop_proof_processes']
    processes = [(helper['pid'], helper['original_start_ticks'])]
    children = [result['process']]
    if action != 'create':
        proof = load_json(bounded_regular_file(folder / 'loop-proof-2' / 'stdout', 16384))
        lease = proof['lease']
        if (context['source'] != terminal['source'] or proof['source'] != terminal['source']
                or proof['loop'] != terminal['loop'] or proof['image'] != context['image']
                or lease['helper']['pid'] != helper['pid'] or lease['helper']['start_ticks'] != helper['original_start_ticks']
                or lease['client']['pid'] != result['process']['pid'] or lease['client']['session'] != result['process']['pid']
                or lease['client']['ppid'] != result['guardian']['pid'] or proof['boot'] != owner['boot']):
            raise ValueError('The original open proof changed')
        if terminal['release']:
            end = read('eventual')
            if end['process'] != result['process'] or end['exit'] != result['exit']:
                raise ValueError('The original terminal is unresolved')
    # The guardian holds the PTY until the password reader exits.
    if action == 'create' or terminal['release']:
        children.append(result['guardian'])
    for child in children:
        family, boot, ticks = child['signature'].split(':')
        if family != 'linux' or boot != owner['boot'] or str(int(ticks)) != ticks:
            raise ValueError('The original process signature changed')
        processes.append((child['pid'], int(ticks)))
    for pid, ticks in processes:
        birth = dict(system='Linux', birth_authority='proc-start-ticks', boot=owner['boot'], pid=pid, start_ticks=ticks)
        if linux_original_process_absence(birth)['original_absent'] is not True:
            raise ValueError('An original process is still present')
    return folder


def check_exit(result, claim):
    folder = Path(result["log"]).parent
    if (folder.resolve(strict=True) != folder or folder.stat().st_mode != 0o40700
            or folder.stat().st_uid != os.getuid()):
        raise ValueError("The original terminal path changed.")
    path, = folder.glob("lease-absence-*-request.json")
    probe = folder / path.name.removesuffix("-request.json")

    if (probe.resolve(strict=True) != probe or probe.stat().st_mode != 0o40700
            or probe.stat().st_uid != os.getuid()):
        raise ValueError("The original process check directory changed.")

    def read(file):
        # The native observer uses the login file mask inside its private directory.
        info = file.lstat()
        if (info.st_mode not in (0o100600, 0o100640, 0o100644, 0o100660, 0o100664)
                or info.st_nlink != 1 or info.st_uid != os.getuid() or info.st_size > 256 * 1024):
            raise ValueError("The original process check record changed.")
        if file.name == "stderr":
            return info.st_size
        return json.loads(file.read_bytes())

    pending, = result["loop_proof_processes"]
    request = read(path)
    expected = dict(schema=1, pid=pending["pid"], boot=pending["boot"], state="absent",
                    original_absent=True, original_start_ticks=pending["original_start_ticks"])
    if (request["lock"] != claim["lock"]
            or request["guardian"]["pid"] != result["guardian"]["pid"]
            or request["helper"]["pid"] != pending["pid"]
            or request["helper"]["start_ticks"] != pending["original_start_ticks"]
            or read(probe / "stdout")["helper"] != expected or read(probe / "stderr")):
        raise ValueError("No late confirmation for the original helper.")
    for item in (result["guardian"], result["process"], pending, read(probe / "retained.json")):
        pid = item["pid"]
        if type(pid) is not int or pid <= 1 or Path("/proc", str(pid)).exists():
            raise ValueError("An original process ID is still in use.")
    return expected


def close_mount(request):
    claim = request["claim"]
    result = request["late_exit"]
    helper = check_exit(result, claim)
    cli = Path(result["argv"][0])
    point = claim["mountpoint"]
    if (os.getuid() != claim["lock"]["uid"] or os.getuid() == 0 or sha256_file(cli) != request["sha256"]
            or storage_source_record(Path(claim["image"]).lstat()) != claim["source"]):
        raise ValueError("The installed CLI or original image changed.")
    descriptor = open_mount_directory(point)
    try:
        if linux_mount_identity(point, descriptor) != request["mount"]:
            raise ValueError("The original XFS mount changed.")
    finally:
        os.close(descriptor)
    env = {k: v for k, v in os.environ.items() if k in ("PATH", "HOME", "LOGNAME", "USER")}
    subprocess.run([str(cli), "close", point], check=True, env=env, stdin=subprocess.DEVNULL,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return helper


def release_late_exit(target, python, request, fixture, previous, observed):
    claim = previous["claim"]
    if observed["claim"] != claim:
        raise ValueError("The original Linux storage fixture changed.")
    if observed == previous:
        observed = fixture("observe-open-verify")
    if observed["state"]["status"] == "open":
        state = observed["state"]
        chain = state["current_chain"]
        if (observed["claim"] != claim or state != previous["state"] | dict(status="open", current_chain=chain)
                or not isinstance(chain, dict) or chain["image"] != claim["image"] or chain["source"] != claim["source"]):
            raise ValueError("The final Linux source chain differs from the original file.")
        functions = (mount_root_metadata, open_mount_directory, sha256_file, storage_source_record, mount_inventory,
                     mount_unescape, linux_mount_identity, check_exit, close_mount)
        program = ("import hashlib,json,os,re,stat,subprocess,sys\nfrom pathlib import Path\n"
                   + "\n".join(map(getsource, functions)) + "\nprint(json.dumps(close_mount(json.load(sys.stdin))))")
        proof = run(target, python, program, request | dict(mount=chain["mount"]), timeout=300)
        atomic_json(target.output / "helper-exit.json", proof)
        observed = fixture("observe-close-verify")
    state = observed["state"]
    if (observed["claim"] != claim or state["status"] not in {"closed", "retired"}
            or state["next_phase"] != 3 or state["current_chain"] is not None
            or state["original_chain"] != previous["state"]["original_chain"]):
        raise ValueError("The original vault did not close.")
    if state["status"] == "closed":
        state = fixture("retire")["state"]
    if state["status"] != "retired" or state["release"]["kernel_loops"] or state["release"]["process_references"]:
        raise ValueError("The original vault still has references.")
