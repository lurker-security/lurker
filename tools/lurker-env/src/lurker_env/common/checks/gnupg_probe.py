"""Exercise GnuPG passphrase and required-PQC modes with disposable keys."""

import os
import re
import secrets
import shutil
import socket
import tempfile
import time
from pathlib import Path
from urllib.parse import unquote

from lurker_env.common.records import atomic_json
from lurker_env.common.scratch import scratch_root
from lurker_env.common.transport.jobs import process_identity

from .age_probe import PAYLOAD
from .probe_commands import ProbeCommands
from .probes import capability, resolve_tool


def socket_absent(path):
    """Use a relative socket name so a long journal path does not hide a peer."""
    path = Path(path)
    previous = os.open(".", os.O_RDONLY)
    try:
        try:
            directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        except FileNotFoundError:
            return True
        except OSError:
            return False
        try:
            os.fchdir(directory)
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                client.settimeout(1)
                try:
                    client.connect(path.name)
                except (FileNotFoundError, ConnectionRefusedError):
                    return True
                except OSError:
                    return False
            return False
        finally:
            os.close(directory)
    finally:
        os.fchdir(previous)
        os.close(previous)


def close_agent(gpgconf, home, trace):
    helper = Path(gpgconf).with_name("gpg-connect-agent")
    agent = trace.run("agent-pid", [helper, "--homedir", home, "--no-autostart", "GETINFO pid", "/bye"])
    pids = [int(match[1]) for line in agent.stdout.splitlines() if (match := re.fullmatch(rb"D ([1-9][0-9]*)", line))] if agent and agent.returncode == 0 else []
    identity = {"pid": pids[0], "signature": process_identity(pids[0])} if len(pids) == 1 else None
    location = trace.run("agent-socket", [gpgconf, "--homedir", home, "--list-dirs", "agent-socket"])
    path = Path(unquote(location.stdout.decode().strip())) if location and location.returncode == 0 else None
    trace.agent_identity = {"process": identity, "socket": str(path) if path else None, "home": str(home)}
    if not trace.succeeds("keyring-close", [gpgconf, "--homedir", home, "--kill", "all"]):
        return False
    if path is None or not path.is_absolute():
        return False
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        live = identity is not None and bool(identity["signature"]) and process_identity(identity["pid"]) == identity["signature"]
        if not live and socket_absent(path):
            return True
        time.sleep(0.1)
    return False


def probe(host, environment, journal):
    gpg = resolve_tool("gpg", host, environment)
    gpgconf = Path(gpg).resolve().with_name("gpgconf") if gpg else None
    observed = {"path": gpg, "passphrase": False, "pq_recipient": False, "pqc_option": False, "cleanup": False}
    records, trace, fixture = [], None, None
    if gpg and gpgconf.is_file():
        # AF_UNIX limits the complete socket path on Linux, BSD and macOS.
        scratch = environment.get("TMPDIR") or scratch_root()
        root = Path(tempfile.mkdtemp(prefix="ll-gpg-", dir=scratch))
        info = root.stat()
        fixture = {"path": str(root), "uid": info.st_uid, "device": info.st_dev, "inode": info.st_ino}
        trace = None
        try:
            home = root / "keyring"
            home.mkdir(mode=0o700)
            observed["retained_keyring"] = str(home)
            atomic_json(Path(journal) / "gnupg-probe.json", {"schema": 1, "fixture": fixture,
                                                           "observed": observed, "commands": records, "status": "started"})
            env = environment | {"GNUPGHOME": str(home)}
            env.pop("GPG_AGENT_INFO", None)
            trace = ProbeCommands(root, env)
            source, ciphertext, restored = root / "source", root / "ciphertext", root / "restored"
            source.write_bytes(PAYLOAD)
            password = secrets.token_urlsafe(32).encode() + b"\n"
            base = [gpg, "--no-options", "--homedir", home, "--batch", "--no-tty", "--pinentry-mode", "loopback"]
            try:
                encrypt = [*base, "--passphrase-fd", "0", "--cipher-algo", "AES256", "--s2k-digest-algo", "SHA512",
                           "--s2k-count", "65011712", "--output", ciphertext, "--symmetric", source]
                if trace.succeeds("passphrase-encrypt", encrypt, private_input=password):
                    if trace.succeeds("passphrase-decrypt", [*base, "--passphrase-fd", "0", "--output", restored,
                                                            "--decrypt", ciphertext], private_input=password):
                        observed["passphrase"] = restored.read_bytes() == PAYLOAD
                options = trace.run("options", [gpg, "--no-options", "--dump-options"])
                observed["pqc_option"] = options is not None and options.returncode == 0 and b"--require-pqc-encryption" in options.stdout.splitlines()
                if observed["pqc_option"] and trace.succeeds("pq-identity", [*base, "--passphrase-fd", "0", "--quick-generate-key",
                                                                         "Lurker setup probe <probe@invalid>", "pqc", "default", "0"], private_input=password):
                    public = trace.run("pq-list", [*base, "--with-colons", "--list-keys"])
                    fingerprints = [line.split(b":")[9] for line in public.stdout.splitlines() if line.startswith(b"fpr:")] if public and public.returncode == 0 else []
                    if fingerprints:
                        ciphertext.unlink(missing_ok=True)
                        restored.unlink(missing_ok=True)
                        if trace.succeeds("pq-encrypt", [*base, "--trust-model", "always", "--require-pqc-encryption",
                                                         "--recipient", fingerprints[0].decode("ascii"), "--output", ciphertext, "--encrypt", source]):
                            if trace.succeeds("pq-decrypt", [*base, "--passphrase-fd", "0", "--output", restored,
                                                            "--decrypt", ciphertext], private_input=password):
                                observed["pq_recipient"] = restored.read_bytes() == PAYLOAD
            finally:
                observed["cleanup"] = close_agent(gpgconf, home, trace)
                records = trace.records
        finally:
            if observed["cleanup"]:
                shutil.rmtree(root)
                observed.pop("retained_keyring", None)
            else:
                observed["retained_keyring"] = str(root / "keyring")
                atomic_json(Path(journal) / "gnupg-probe.json", {"schema": 1, "fixture": fixture, "observed": observed, "commands": records,
                                                               "agent": getattr(trace, "agent_identity", None)})
                raise RuntimeError("GnuPG probe cleanup is uncertain, retain the private keyring and machine lock")
    atomic_json(Path(journal) / "gnupg-probe.json", {"schema": 1, "status": "finished", "fixture": fixture,
                                                   "agent": getattr(trace, "agent_identity", None),
                                                   "observed": observed, "commands": records})
    return [
        capability("file.gnupg-passphrase", {"round_trip": True, "cleanup": True}, observed,
                   observed["passphrase"] and observed["cleanup"], "Install GnuPG and its agent, then repeat the isolated passphrase probe."),
        capability("file.gnupg-pq", {"round_trip": True, "required_pqc": True, "cleanup": True}, observed,
                   observed["pq_recipient"] and observed["pqc_option"] and observed["cleanup"],
                   "Select GnuPG with working --require-pqc-encryption and post-quantum recipient generation."),
    ]
