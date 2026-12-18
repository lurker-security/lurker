#!/usr/bin/env python3
"""Linux explicit file-vault interchanges and cross-UID VeraCrypt exclusion.

Run as root on a disposable Linux VM for both checks, or use --login-only
as the assigned login account for the Btrfs interchanges alone.
No existing volume, forced unmount or filesystem repair is used.
"""
import argparse
import json
import os
from pathlib import Path
import pwd
import re
import subprocess
import tempfile
import time


def is_mounted(path):
    # Root cannot stat another user's FUSE mount without allow_root. The native
    # mount table identifies it without reading the mounted plaintext.
    expected = os.fsencode(str(path))
    for line in Path("/proc/self/mountinfo").read_bytes().splitlines():
        field = line.split()[4]
        decoded = re.sub(rb"\\([0-7]{3})", lambda match: bytes([int(match.group(1), 8)]), field)
        if decoded == expected:
            return True
    return False


def login_matrix(cli, result):
    """Run installed binary-keyfile interchanges as the login user on a disposable guest."""
    if not 0 < os.getuid() == os.geteuid():
        raise ValueError("Login interchanges require an ordinary account")
    # Do not load checkout modules in the cross-UID root controller.
    import platform
    import shutil
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "common/src"))
    from lurker_lab.common.mount_paths import open_mount_directory
    from lurker_lab.common.records import atomic_bytes, atomic_json
    from lurker_lab.suites.fixtures import qualification_fixtures
    from lurker_lab.suites.linux.linux_create_policy import no_private_sessions
    from lurker_lab.suites.linux.linux_cross_mode_control import mount_at, prove_login_backing
    from lurker_lab.suites.linux.linux_cross_mode_lifecycle import command, mode_pairs, USER
    from lurker_lab.suites.linux.linux_loop_identity import storage_source_record
    from lurker_lab.suites.linux.linux_state import storage_restored, storage_state
    from lurker_lab.suites.storage.mounted_identity import MountGuard, linux_mount_identity
    from lurker_lab.suites.storage.mounted_namespace import run_namespace_phase
    from lurker_lab.suites.storage.mounted_payload import run_payload_phase
    from lurker_lab.suites.storage.payload_spec import payload_expectations, verified_payloads

    distro = platform.freedesktop_os_release()['ID']
    host = {'arch': 'archlinux', 'opensuse-leap': 'opensuse'}.get(distro, distro)
    lock, bundled = qualification_fixtures()
    if not all(item['available'] for item in lock['payloads'].values()):
        raise ValueError("A pinned storage input is unavailable")
    inputs = verified_payloads({name: bundled[item['path']] for name, item in lock['payloads'].items()}, 'write')
    report = {'schema': 1, 'suite': 'login-mode-interchange', 'host': host, 'cases': [], 'status': 'running'}

    def inventory():
        return {'valid': True, **storage_state()}

    def exercise(method, modes, entry):
        root = Path(tempfile.mkdtemp(prefix='lurker-login-modes-', dir='/tmp'))
        entry['fixture'] = str(root)
        source, key, point, runtime = (root / name for name in ('vault', 'binary.key', 'mount', 'runtime'))
        runtime.mkdir(mode=0o700)
        point.mkdir(mode=0o700)
        atomic_bytes(key, b'\0\n' + os.urandom(30))
        environment = {'HOME': str(root), 'TMPDIR': str(runtime), 'LC_ALL': 'C.UTF-8',
                       'PATH': '/usr/sbin:/usr/bin:/sbin:/bin'}
        before = inventory()

        def launch(action, mode):
            argv = command(str(cli), method, mode, action, source, point, cipher='aes', key=key)
            process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL, env=environment)
            if process.wait(timeout=300) != 0:
                raise RuntimeError('Login CLI failed during ' + action)

        def closed():
            if (storage_source_record(source.lstat()) != claim or not no_private_sessions(runtime)
                    or not storage_restored(before, inventory()) or any(point.iterdir())):
                raise RuntimeError('The original source or final native inventory changed')

        launch('create', modes[0])
        claim = storage_source_record(source.lstat())
        if (claim['uid'], claim['mode'], claim['links'], claim['bytes']) != (os.getuid(), 0o100600, 1, 512 * 1024**2):
            raise RuntimeError('Unsafe login vault publication')
        closed()
        for phase, mode in zip(('write', 'append', 'verify'), (modes[0], modes[-1], modes[0]), strict=True):
            initial = inventory()
            launch('mount', mode)
            row = mount_at(point)
            if row is None or not {'rw', 'nosuid', 'nodev'} <= set(row[4]) or storage_source_record(source.lstat()) != claim:
                raise RuntimeError('Missing or changed writable login mount')
            descriptor = open_mount_directory(str(point))
            try:
                mount = linux_mount_identity(str(point), descriptor)
            finally:
                os.close(descriptor)
            if (mount['mount_id'] != str(row[0]) or mount['readonly'] or mount['root']['uid'] != os.getuid()
                    or mount['root']['mode'] != 0o40700 or mount['namespace'] != before['mount_namespace']):
                raise RuntimeError('Held mount identity or access differs from login fixture')
            if mode == USER:
                sessions = list((runtime / f'lurker-userspace-{os.getuid()}').glob('volume-*/session.json'))
                if initial['devices'] != inventory()['devices']:
                    raise RuntimeError('Unexpected native device during login mount')
                prove_login_backing(source, (claim['device'], claim['inode']), point, row, sessions, (), filesystem='btrfs')
            elif mount['filesystem'] != 'btrfs' or not no_private_sessions(runtime):
                raise RuntimeError('Expected a native Btrfs mount')
            with MountGuard(str(point), mount, os.getuid()) as guard:
                receipt = run_payload_phase(guard, inputs, phase, root / phase)
                if phase == 'write':
                    run_namespace_phase(guard, inputs, 'write', root / 'namespace')
                hashes = {name: item['sha256'] for name, item in receipt['files'].items()}
                if hashes != {name: item['sha256'] for name, item in payload_expectations(phase).items()}:
                    raise RuntimeError('Incomplete or changed payload digests')
            if mount_at(point) != row or storage_source_record(source.lstat()) != claim:
                raise RuntimeError('Ownership changed before release')
            launch('unmount', mode)
            closed()
            entry['phases'].append({'phase': phase, 'mode': mode, 'mount_id': row[0], 'payload_sha256': hashes})
        shutil.rmtree(root)
        del entry['fixture']

    for method in ('luks1', 'luks2', 'veracrypt'):
        for modes in mode_pairs(host, method):
            entry = {'method': method, 'modes': list(modes), 'status': 'running', 'phases': []}
            report['cases'].append(entry)
            atomic_json(result, report)
            try:
                exercise(method, modes, entry)
            except Exception as error:
                entry.update(status='failed', error_type=type(error).__name__)
                report['status'] = 'failed'
                atomic_json(result, report)
                return 1
            entry['status'] = 'passed'
    report['status'] = 'passed'
    atomic_json(result, report)
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prefix", type=Path, required=True)
    parser.add_argument("--user", default=os.environ.get("SUDO_USER"))
    parser.add_argument("--result", type=Path, required=True)
    parser.add_argument("--race-rounds", type=int, default=3)
    parser.add_argument("--login-only", action="store_true")
    args = parser.parse_args()
    os.umask(0o077)
    if args.login_only:
        if not 0 < os.getuid() == os.geteuid():
            parser.error("--login-only needs an ordinary login user")
        return login_matrix(args.prefix.resolve(strict=True) / "bin/lurker", args.result)
    if os.geteuid() != 0:
        parser.error("Run as root inside a disposable VM")
    if args.race_rounds < 1:
        parser.error("--race-rounds must be positive")
    prefix = args.prefix.resolve(strict=True)
    cli = prefix / "bin/lurker"
    crypto = prefix / "libexec/lurker/backends/lurker-veracrypt"
    for path in [cli, *cli.parents]:
        metadata = path.stat()
        if metadata.st_uid != 0 or metadata.st_mode & 0o022:
            parser.error("Root tests require an administrator-controlled executable and ancestors")
    if not args.user:
        parser.error("Supply --user or invoke through sudo")
    user = pwd.getpwnam(args.user)
    if user.pw_uid == 0:
        parser.error("The fixture owner must be unprivileged")
    root = Path(tempfile.mkdtemp(prefix="lurker-cross-mode-", dir="/tmp"))
    key = root / "binary key.bin"
    key.write_bytes(b"\0\n" + os.urandom(126))
    os.chown(key, user.pw_uid, user.pw_gid)
    source = root / "source 密碼.hc"
    alias = root / "hard-link alias.hc"
    user_mount, kernel_mount = root / "user mount", root / "kernel mount"
    auxiliary = root / "direct-native"
    for path in [user_mount, kernel_mount, auxiliary]:
        path.mkdir(mode=0o700); os.chown(path, user.pw_uid, user.pw_gid)
    os.chown(root, user.pw_uid, user.pw_gid)
    # The cross-UID user owns the fixture and can replace names there.
    # Keep root diagnostics outside it.
    logs_dir = Path(tempfile.mkdtemp(prefix="lurker-cross-mode-logs-", dir="/tmp"))
    env = os.environ.copy(); env["LC_ALL"] = "C.UTF-8"
    for name in ["LURKER_BACKEND_DIR", "LURKER_USERSPACE_DIR", "LD_LIBRARY_PATH", "XDG_RUNTIME_DIR"]:
        env.pop(name, None)
    report = {"schema": 1, "suite": "linux-cross-mode-source-exclusion", "status": "running",
              "source_commit": json.loads((prefix / "share/lurker/manifest.json").read_text())["source_commit"],
              "root": str(root), "logs": str(logs_dir), "cases": [], "started": time.time()}
    opened = []
    pending = []
    sequence = 0

    def save():
        args.result.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(mode="w", dir=args.result.parent, delete=False) as temporary:
            json.dump(report, temporary, indent=2)
            temporary.write("\n")
        os.replace(temporary.name, args.result)

    def command(route, action, path=source):
        mode = "unprivileged" if route == "user" else "privileged"
        result = [str(cli), action, "--method", "veracrypt", "--mode", mode]
        if action in ["create", "mount"]: result.extend(["--key-file", str(key)])
        result.append(str(path))
        if action == "create": result.append("--size=154MiB")
        if action == "mount": result.append(str(user_mount if route == "user" else kernel_mount))
        return ["runuser", "-u", args.user, "--", *result] if route == "user" else result

    def execute(arguments, expected=True):
        nonlocal sequence
        sequence += 1
        with (logs_dir / f"command-{sequence:03}.log").open("wb") as log:
            result = subprocess.Popen(arguments, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, env=env)
            pending.append(result)
            result.wait(timeout=120)
        if not 0 <= result.returncode < 126 or (result.returncode == 0) != expected:
            raise RuntimeError(f"Unexpected exit {result.returncode}; command-{sequence:03}.log")

    def mount(route, path=source):
        execute(command(route, "mount", path))
        point = user_mount if route == "user" else kernel_mount
        if not is_mounted(point): raise RuntimeError("CLI succeeded without attaching its fixture")
        opened.append((route, point))

    def close():
        while opened:
            route, point = opened[-1]
            execute(command(route, "unmount", point))
            if is_mounted(point): raise RuntimeError("Fixture remained mounted after close")
            opened.pop()

    def rejected(route, path=source):
        execute(command(route, "mount", path), expected=False)
        point = user_mount if route == "user" else kernel_mount
        if is_mounted(point): raise RuntimeError("Rejected duplicate attached storage")

    def case(name, function):
        started = time.monotonic()
        entry = {"name": name, "status": "running"}; report["cases"].append(entry); save()
        try:
            function(); entry["status"] = "passed"
        except Exception as error:
            entry.update(status="failed", diagnostic=str(error)); raise
        finally:
            entry["duration_seconds"] = round(time.monotonic() - started, 3); save()

    def active_user():
        mount("user")
        rejected("kernel"); rejected("kernel", alias)
        moved = root / "renamed source.hc"
        source.rename(moved)
        try: rejected("kernel", moved)
        finally: moved.rename(source)
        close()

    def active_kernel():
        mount("kernel")
        rejected("user"); rejected("user", alias)
        source.unlink()
        try:
            rejected("user", alias)
            direct_env = dict(env, TMPDIR=str(auxiliary))
            arguments = ["runuser", "-u", args.user, "--", "env", "TMPDIR=" + str(auxiliary), str(crypto), "-t", "--mount", "--filesystem=none",
                         "--mount-options=nokernelcrypto", "--stdin", "--non-interactive", "--pim=0", "--protect-hidden=no", "-k", str(key), str(alias)]
            # Bypass the Rust preflight to exercise the post-flock native check.
            with (logs_dir / "direct-native.log").open("wb") as log:
                process = subprocess.Popen(arguments, stdin=subprocess.PIPE, stdout=log, stderr=subprocess.STDOUT, env=direct_env)
                pending.append(process)
                process.communicate(b"\n", timeout=60)
            if not 0 < process.returncode < 126: raise RuntimeError("Native driver bypassed a deleted kernel backing inode")
            if any(is_mounted(path) for path in auxiliary.iterdir()):
                raise RuntimeError("Rejected direct native request left a decrypted mount")
        finally: os.link(alias, source)
        close()

    def race():
        logs = [(logs_dir / "race-kernel.log").open("wb"), (logs_dir / "race-user.log").open("wb")]
        processes = []
        try:
            for log, argv in zip(logs, (command("kernel", "mount", alias), command("user", "mount")), strict=True):
                child = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, env=env)
                processes.append(child)
                pending.append(child)
            simultaneous = all(child.poll() is None for child in processes)
            codes = [child.wait(timeout=120) for child in processes]
        finally:
            for log in logs:
                log.close()
        mounted = [(route, point) for route, point in [("kernel", kernel_mount), ("user", user_mount)] if is_mounted(point)]
        opened.extend(mounted)
        winners = [route for route, code in zip(("kernel", "user"), codes) if code == 0]
        if (not simultaneous or min(codes) < 0 or max(codes) >= 126 or len(winners) != 1
                or winners != [route for route, _ in mounted]):
            raise RuntimeError(f"Concurrent startup did not have exactly one winner: exits={codes}, mounts={len(mounted)}")
        close()

    def login():
        output = root / "login-interchange.json"
        report["login_report"] = str(output)
        argv = ["runuser", "-u", args.user, "--", "python3", "-I", "-B", str(Path(__file__).resolve()),
                "--login-only", "--prefix", str(prefix), "--result", str(output)]
        with (logs_dir / "login.log").open("xb") as log:
            process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, env=env)
            pending.append(process)
            if process.wait(timeout=7200) != 0:
                raise RuntimeError("Login interchange failed, see the private login report")

    try:
        case("login-mode-interchange", login)
        case("create-disposable-user-container", lambda: execute(command("user", "create")))
        os.link(source, alias)
        case("user-first-root-alias-and-rename-rejected", active_user)
        case("kernel-first-user-alias-and-deleted-backing-rejected", active_kernel)
        for index in range(args.race_rounds): case(f"concurrent-root-user-startup-{index + 1}", race)
        report["status"] = "passed"
    except Exception as error:
        report.update(status="failed", diagnostic=str(error))
    finally:
        for route, point in [("kernel", kernel_mount), ("user", user_mount)]:
            if is_mounted(point) and (route, point) not in opened: opened.append((route, point))
        report["pending_processes"] = [child.pid for child in pending if child.poll() is None]
        # A missed observation deadline cannot authorize killing a worker
        # or a competing release. Preserve the original disposable fixture.
        if report["pending_processes"]:
            report.update(status="failed", cleanup_error="Unresolved process ownership")
        elif report["status"] == "passed" and opened:
            report.update(status="failed", cleanup_error="Unexpected remaining mount")
        report["retained_mounts"] = [str(point) for _, point in opened]
        report["finished"] = time.time(); report["duration_seconds"] = round(report["finished"] - report["started"], 3); save()
    print(json.dumps({"status": report["status"], "passed": sum(item["status"] == "passed" for item in report["cases"]), "result": str(args.result)}))
    return report["status"] != "passed"


if __name__ == "__main__":
    raise SystemExit(main())
