"""Exercise GnuPG passphrase and required-PQC modes with disposable keys."""

from pathlib import Path
import secrets
import tempfile

from lurker_lab.common.records import atomic_json
from .age_probe import PAYLOAD
from .probe_commands import ProbeCommands
from .probes import capability, resolve_tool


def probe(host, environment, journal):
    gpg = resolve_tool("gpg", host, environment)
    gpgconf = Path(gpg).resolve().with_name("gpgconf") if gpg else None
    observed = {"path": gpg, "passphrase": False, "pq_recipient": False, "pqc_option": False, "cleanup": False}
    records = []
    if gpg and gpgconf.is_file():
        with tempfile.TemporaryDirectory(prefix="gnupg-probe-", dir=journal) as directory:
            root = Path(directory)
            home = root / "keyring"
            home.mkdir(mode=0o700)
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
                observed["cleanup"] = trace.succeeds("keyring-close", [gpgconf, "--homedir", home, "--kill", "all"])
                records = trace.records
    atomic_json(Path(journal) / "gnupg-probe.json", {"schema": 1, "observed": observed, "commands": records})
    return [
        capability("file.gnupg-passphrase", {"round_trip": True, "cleanup": True}, observed,
                   observed["passphrase"] and observed["cleanup"], "Install GnuPG and its agent, then repeat the isolated passphrase probe."),
        capability("file.gnupg-pq", {"round_trip": True, "required_pqc": True, "cleanup": True}, observed,
                   observed["pq_recipient"] and observed["pqc_option"] and observed["cleanup"],
                   "Select GnuPG with working --require-pqc-encryption and post-quantum recipient generation."),
    ]
