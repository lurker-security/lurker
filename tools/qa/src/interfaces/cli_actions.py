"""A02 checks the installed CLI with private, disposable files."""

from copy import deepcopy
from dataclasses import dataclass
from io import BytesIO
import math
import os
from pathlib import Path
import secrets
import stat

from lurker_lab.suites.cases import matches_recipe
from lurker_lab.common.records import atomic_bytes, bounded_regular_file, load_json
from lurker_lab.suites.file_crypto.cms_certificates import native_command
from lurker_lab.suites.file_crypto.cms_selection import select_provider, verified_selection
from lurker_lab.suites.file_crypto.file_catalog import CMS_FAILURES, GPG_PACKET_TYPES
from lurker_lab.suites.file_crypto.gpg_recipient_metadata import observe_recipient_prefix
from lurker_lab.suites.file_crypto.gpg_recipients_fixture import GnuPGRecipients, PRIVATE_STDOUT
from lurker_lab.suites.packages.installed import installed_candidate, private_environment
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from lurker_lab.suites.planning.catalog import assertion, key_for
from .helper_recipe import helper_system
from .private_cleanup import private_payload


OPERATION = "cli-actions"
PROMPT = "Type the action name to continue:"
LINK_ERROR = "Choose one regular file without symbolic or additional hard links."
KEY_WRITTEN = "Key material written."
SAMPLE = b"A02\x00Private file.\xff\n" * 33
CMS_FIXTURES = ("cms-provider-match", ("fixture-old", 0), ("fixture-new", 0), "credentials-private")
HEADERS = {
    "age": {"armor": False, "passphrase": False},
    "openssl": {"aes256gcm": True, "encoding": "DER"},
    "gnupg": {"packets": ["pubkey enc", "encrypted payload"]},
}


def _recipient_steps(exported, mismatch, refused):
    return (
        ("export-old", 0, exported), ("export-new", 0, exported), "public-keys-distinct",
        ("check-pair", 0, "Key validation passed."), ("reject-mismatch", 1, mismatch),
        ("encrypt-original", 0, "encrypt complete."), "private-cipher",
        ("read-metadata", 0), "unverified-metadata",
        ("replace-recipient", 0, "recipientSet complete."), "distinct-copy",
        ("check-new", 0, "File authenticated."), ("reject-old", 1, refused),
        ("decrypt-copy", 0, "decrypt complete."), ("decrypt-original", 0, "decrypt complete."),
        "both-restore-input", "source-preserved",
    )


def _signature_steps(wrong_signer):
    return (
        ("sign", 0, "Signature created."), "signature-private",
        ("verify", 0, "Signature verified."), ("reject-signer", 1, wrong_signer),
        ("reject-change", 1, "failed ("), "source-preserved",
    )


# A command has a label, an exit code and the required text. A separate
# label checks a file or a resource. Only comparisons enter the report.
PROFILES = {
    "session": ("none", (
        ("list-text", 0, {"line": "No active sessions."}),
        ("list-json", 0, {"line": "[]"}),
        ("status-unknown", 1, "Target is untracked."),
    )),
    "age-benchmark": ("age", (("benchmark-json", 0), "one-file-round-trip")),
    "age-recipients": ("age", (
        ("generate-old", 0, KEY_WRITTEN), ("generate-new", 0, KEY_WRITTEN), "private-keys-distinct",
        ("refuse-overwrite", 1, "Choose a new output file."), "key-preserved",
        *_recipient_steps(KEY_WRITTEN, "Age identity does not match recipient.", "Decrypting age file:"),
    )),
    "openssl-key-pair": ("openssl", (
        "cms-provider-match", ("generate-key", 0, KEY_WRITTEN), "private-key-encrypted",
        ("check-generated", 0, "Key validation passed."), ("reject-passphrase", 1, "openssl failed ("),
        ("refuse-overwrite", 1, "Choose a new output file."), "key-preserved", "provider-bound",
    )),
    "openssl-recipients": ("openssl", (
        *CMS_FIXTURES, *_recipient_steps(KEY_WRITTEN, "Private key does not match certificate.",
                                        "OpenSSL CMS failed ("), "provider-bound",
    )),
    "openssl-signatures": ("openssl", (*CMS_FIXTURES, *_signature_steps("openssl failed ("), "provider-bound")),
    "gnupg-recipients": ("gnupg", (
        "recipient-fixtures-ready", ("list-recipients", 0), "listed-fingerprint",
        *_recipient_steps("Recipient exported.", "Fingerprint mismatch.", "GnuPG could not find a matching private key."),
        "keyrings-confined", "agents-closed",
    )),
    "gnupg-signatures": ("gnupg", (
        "recipient-fixtures-ready", *_signature_steps("Unexpected signer."), "keyrings-confined", "agents-closed",
    )),
    "gnupg-add": ("gnupg", (
        "recipient-fixtures-ready", ("encrypt-original", 0, "encrypt complete."), "private-cipher",
        ("add-recipient", 0, "Recipients added."), "same-encrypted-payload",
        ("decrypt-old", 0, "decrypt complete."), ("decrypt-new", 0, "decrypt complete."),
        "both-restore-input", "source-preserved", "keyrings-confined", "agents-closed",
    )),
}
for action, message in (("scramble", "File overwritten and verified."),
                        ("shred", "File overwritten, verified and deleted.")):
    PROFILES[action] = ("none", (
        ("refuse-symlink", 1, LINK_ERROR),
        ("refuse-hard-link", 1, LINK_ERROR),
        ("cancel", 1, PROMPT, "Cancelled."),
        "original-preserved",
        ("confirm", 0, PROMPT, message),
        "contents-overwritten",
        "file-deleted" if action == "shred" else "file-kept",
    ))


def cli_action_recipes(host):
    system = helper_system(host)
    recipes = []
    for variant, (backend, steps) in PROFILES.items():
        parts = key_for(host, "A02").split("/")
        parts[2], parts[5], parts[7], parts[-1] = backend, "none" if variant == "session" else "file", "cli", variant
        checks = [assertion("installed-artifact-match")]
        diagnostics = {}
        for step in steps:
            if step == "unverified-metadata":
                checks.append(assertion(step, {"method": backend, "size_difference": 0, "verified": False,
                                               "header": deepcopy(HEADERS[backend])}))
                continue
            if isinstance(step, str):
                checks.append(assertion(step))
                continue
            label, code, *messages = step
            diagnostics[label] = {f"text-{n}": deepcopy(text) for n, text in enumerate(messages)}
            if label == "add-recipient":
                diagnostics[label]["gnupg-packet-policy"] = "Only public-key-only GnuPG messages support --add."
            if label == "encrypt-original" and backend == "openssl":
                diagnostics[label].update(CMS_FAILURES)
            checks.append(assertion(label, {"status": "completed", "protocol_valid": True, "exit": code,
                                            "diagnostics": {key: key.startswith("text-") for key in diagnostics[label]}}))
        checks.extend((assertion("installed-source-unchanged"), assertion("cleanup-complete")))
        recipes.append({
            "schema": 1, "id": "A02", "host": host, "suite": "smoke", "key": "/".join(parts),
            "operation": OPERATION, "artifact_kind": "installed", "requires": [key_for(host, "B05")],
            "fixture": "private-files", "privilege": "login-user", "phase": "exercise",
            "cleanup": "private-files-removed", "timeout_seconds": 600, "assertions": checks,
            "parameters": {"system": system, "backend": backend, "variant": variant,
                           "private_diagnostics": diagnostics},
        })
    return recipes


def _check_result(case, label, result):
    observed = {name: result[name] for name in ("status", "protocol_valid", "exit", "diagnostics")}
    case.check(label, observed, argv=result["argv"], exit_value=result["exit"], duration_ms=result["duration_ms"],
               log=result["published_log"], failure_reason="timeout" if result["status"] == "timeout" else "assertion")


def _idle_sessions(case, inputs, identity, environment):
    # Listing can remove stale entries. Require an empty or absent directory.
    if identity.system == "Darwin":
        path = case.work / "tmp" / "tracking-root"
        result = case.private_operation("tracking-root", [inputs.tools["python"], "-c", PRIVATE_STDOUT, str(path),
                                        "/usr/bin/getconf", "DARWIN_USER_TEMP_DIR"], case.work, environment, inputs)
        if case.retained:
            case.check("list-text", False, failure_reason="timeout")
        if not result["protocol_valid"] or result["exit"] != 0:
            return False
        value = _private(path)
        if (not value.startswith(b"/") or not value.endswith(b"\n") or value.count(b"\n") != 1
                or len(value) > 4096 or b"\0" in value):
            return False
        root = Path(os.fsdecode(value[:-1])) / "lurker-session"
    else:
        base = Path("/run" if identity.system == "Linux" else "/var/run") / "lurker-session"
        if base.is_symlink():
            return False
        root = base / str(identity.uid) if os.path.lexists(base) else Path("/tmp/lurker") / str(identity.uid) / "lurker-session"
    try:
        descriptor = os.open(root, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
        try:
            info = os.fstat(descriptor)
            with os.scandir(descriptor) as entries:
                return (info.st_uid == identity.uid and stat.S_IMODE(info.st_mode) == 0o700
                        and next(entries, None) is None)
        finally:
            os.close(descriptor)
    except FileNotFoundError:
        return True
    except OSError:
        return False


# Give stdin a private terminal with one public answer. Keep the original
# process and output channels under the existing terminal observer.
_PUBLIC_ANSWER = """import os,stat,sys,termios
answer,binary,action,path,*identity=sys.argv[1:]
if (action not in ('scramble','shred') or answer not in ('cancel',action)
        or path not in ('payload/link','payload/target') or os.path.islink('payload')):
    raise SystemExit(126)
if answer==action:
    file=os.lstat(path)
    if (path!='payload/target' or not stat.S_ISREG(file.st_mode) or file.st_nlink!=1
            or file.st_uid!=os.getuid() or stat.S_IMODE(file.st_mode)!=0o600
            or [file.st_dev,file.st_ino,file.st_size]!=list(map(int,identity))):
        raise SystemExit(126)
master,slave=os.openpty()
# No reader drains echo from this input-only terminal.
settings=termios.tcgetattr(slave)
settings[3]&=~(termios.ECHO|termios.ECHONL)
termios.tcsetattr(slave,termios.TCSANOW,settings)
os.dup2(slave,0)
os.close(slave)
os.set_inheritable(master,True)
os.write(master,(answer+'\\n').encode('ascii'))
os.execv(binary,[binary,action,path])
"""


def _shredder(case, inputs, binary, environment, action):
    payload = case.work / "payload"
    source, link = payload / "target", payload / "link"
    # Include one more block than the overwrite buffer.
    data = bytes(range(256)) * 528
    atomic_bytes(source, data)

    def run(label, path, answer=None):
        name = str(path.relative_to(case.work))
        argv = [binary, action, name]
        if answer is not None:
            argv = [inputs.tools["python"], "-c", _PUBLIC_ANSWER, answer, *argv,
                    str(original.st_dev), str(original.st_ino), str(original.st_size)]
        result = case.private_operation(label, argv, case.work, environment, inputs, timeout_seconds=30)
        _check_result(case, label, result)

    # An open descriptor also permits a check of the bytes after unlink.
    with source.open("rb", buffering=0) as stream:
        original = os.fstat(stream.fileno())
        link.symlink_to(source)
        run("refuse-symlink", link)
        link.unlink()
        os.link(source, link)
        run("refuse-hard-link", source)
        link.unlink()
        run("cancel", source, "cancel")
        case.check("original-preserved", os.path.lexists(source) and os.path.samestat(original, source.lstat())
                   and source.lstat().st_nlink == 1 and stream.read(len(data) + 1) == data)
        run("confirm", source, action)
        stream.seek(0)
        after = stream.read(len(data) + 1)
        case.check("contents-overwritten", len(after) == len(data) and all(
            after[i:i+4096] != data[i:i+4096] and len(set(after[i:i+4096])) > 1 for i in range(0, len(data), 4096)))
        if action == "shred":
            case.check("file-deleted", os.fstat(stream.fileno()).st_nlink == 0 and not list(payload.iterdir()))
        else:
            case.check("file-kept", os.path.lexists(source) and os.path.samestat(original, source.lstat())
                       and source.lstat().st_nlink == 1)


def _private(path):
    """Return a bounded, nonempty private file. Keep its bytes out of receipts."""
    try:
        info = path.lstat()
        if (stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600
                and info.st_uid == os.getuid() and info.st_nlink == 1):
            return bounded_regular_file(path, 1024 * 1024)
    except (OSError, ValueError):
        pass
    return b""


def _private_json(path):
    try:
        return load_json(_private(path))
    except (ValueError, RecursionError):
        return None


def _benchmark(path, system):
    # The result must describe one 4 MiB round trip. No speed is required.
    rows = _private_json(path)
    if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict):
        return False
    row = rows[0]
    host = "macos" if system == "Darwin" else system.lower()
    if (set(row) != {"method", "host", "workload", "seconds", "MiB_per_second"}
            or row["method"] != "age" or row["host"] != host
            or row["workload"] != "4 MiB round trip including setup and verification"):
        return False
    seconds, rate = row["seconds"], row["MiB_per_second"]
    return (all(type(value) is float and value > 0 for value in (seconds, rate))
            and math.isclose(seconds * rate, 8.0))


def packet_types(record):
    """Record only known packet classes. Never copy arbitrary CLI text."""
    header = record.get("header") if isinstance(record, dict) else None
    packets = header.get("packets") if isinstance(header, dict) else None
    if not isinstance(packets, list) or len(packets) > 32:
        return None
    return [name if name in GPG_PACKET_TYPES else "other" for name in packets]


def _metadata(record, size):
    """Return only public header fields. Preserve the original packet classes in evidence."""
    if (not isinstance(record, dict) or set(record) != {"bytes", "method", "verified", "header"}
            or type(record["bytes"]) is not int or type(record["verified"]) is not bool
            or not isinstance(record["method"], str) or record["method"] not in HEADERS):
        return None
    method, header = record["method"], record["header"]
    if not isinstance(header, dict) or header.keys() != HEADERS[method].keys():
        return None
    if method == "gnupg":
        header = {"packets": ["encrypted payload" if item in ("encrypted data", "aead encrypted") else item
                              for item in (packet_types(record) or [])]}
    elif method == "openssl":
        header = {"encoding": "DER" if header["encoding"] == "DER" else "other",
                  "aes256gcm": header["aes256gcm"] if type(header["aes256gcm"]) is bool else None}
    elif any(type(value) is not bool for value in header.values()):
        return None
    return {"method": method, "size_difference": record["bytes"] - size, "verified": record["verified"], "header": header}


def _encrypted_body(data, count):
    stream = BytesIO(data)
    profile = observe_recipient_prefix(stream)
    if not profile["valid"] or profile["symmetric_keys"] or len(profile["recipients"]) != count:
        return b""
    return stream.read()


@dataclass
class _Files:
    case: object
    inputs: object
    binary: str
    environment: dict

    @property
    def method(self):
        return self.case.recipe["parameters"]["backend"]

    def run(self, label, action, *args, capture=None, passphrase=None, environment=None):
        argv = [self.binary, action, "--method", self.method, *map(str, args)]
        if capture:
            argv = [self.inputs.tools["python"], "-c", PRIVATE_STDOUT, str(capture), *argv]
        if passphrase is not None:
            prompts = ["New passphrase: ", "Confirm new passphrase: "] if action == "generateKeyPair" else ["Passphrase: "]
            result = self.case.private_terminal_operation(label, argv, self.case.work, self.environment,
                                                          self.inputs, prompts, [passphrase] * len(prompts))
        else:
            result = self.case.private_operation(label, argv, self.case.work, environment or self.environment, self.inputs)
        _check_result(self.case, label, result)

    def age(self, root):
        old, new = root / "old.key", root / "new.key"
        self.run("generate-old", "generateKeyPair", "--output", old)
        self.run("generate-new", "generateKeyPair", "--output", new)
        original, other = _private(old), _private(new)
        self.case.check("private-keys-distinct", bool(original and other) and original != other)
        self.run("refuse-overwrite", "generateKeyPair", "--output", old)
        self.case.check("key-preserved", _private(old) == original)
        self.replace(root, old, new)

    def openssl(self, root, variant):
        selected = select_provider(self.inputs)
        if not selected:
            self.case.block("setup", {"capability": "file.cms-shared", "available": False})
        provider = verified_selection(self.case, self.inputs, self.environment, selected)
        self.environment = provider.environment
        if variant == "openssl-key-pair":
            key, secret = root / "generated.key", secrets.token_urlsafe(32).encode("ascii")
            self.run("generate-key", "generateKeyPair", "--output", key, passphrase=secret)
            original = _private(key)
            self.case.check("private-key-encrypted", original.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"))
            self.run("check-generated", "check", "--private-key", key, passphrase=secret)
            self.run("reject-passphrase", "check", "--private-key", key, passphrase=b"wrong-" + secret)
            self.run("refuse-overwrite", "generateKeyPair", "--output", key)
            self.case.check("key-preserved", _private(key) == original)
        else:
            old, new = root / "old.key", root / "new.key"
            for key in (old, new):
                label = "fixture-" + key.stem
                args = ["req", "-new", "-x509", "-newkey", "rsa:3072", "-noenc", "-days", "1",
                        "-subj", "/CN=Lurker-" + key.stem, "-keyout", key, "-out", key.with_suffix(".crt")]
                result = native_command(self.case, self.inputs, self.environment, selected, label, args)
                _check_result(self.case, label, result)
            credentials = [_private(p) for key in (old, new) for p in (key, key.with_suffix(".crt"))]
            self.case.check("credentials-private", all(credentials) and len(set(credentials)) == 4)
            if variant == "openssl-signatures":
                self.sign(root, old.with_suffix(".crt"), new.with_suffix(".crt"), key=old)
            else:
                self.replace(root, old, new)
        proof = provider.observation()
        self.case.add_evidence("cms-invocations", proof)
        self.case.check("provider-bound", proof["valid"] and proof["all_match"])

    def gnupg(self, root, variant):
        if not self.inputs.tools.get("gpg"):
            self.case.block("setup", {"capability": "tool.gpg", "available": False})
        keys = GnuPGRecipients(self.case, self.inputs)
        try:
            proof = keys.prepare()
            self.environment = keys.realms["alice"].environment
            if variant == "gnupg-add":
                native = keys.native("alice")
                keys.command("import-bob", [*native, "--import", keys.public["bob"]], self.environment)
            self.case.check("recipient-fixtures-ready", all(proof[name] for name in
                            ("root_private", "agents_live", "private_keys", "distinct")))
            old, new = (keys.profiles[name]["fingerprint"] for name in ("alice", "bob"))
            users = ("alice", "bob")
            if variant == "gnupg-signatures":
                self.sign(root, old, new)
                users = ("alice",)
            elif variant == "gnupg-add":
                self.add_recipient(root, old, new, keys.realms["bob"].environment)
            else:
                listing = root / "recipients"
                self.run("list-recipients", "recipientList", "--json", capture=listing)
                rows = _private_json(listing)
                self.case.check("listed-fingerprint", isinstance(rows, list) and len(rows) == 1
                                and isinstance(rows[0], str) and rows[0].split("\t", 1)[0] == old)
                self.replace(root, old, new, other_environment=keys.realms["bob"].environment)
            records = {name: keys.realms[name].observation() for name in users}
            self.case.add_evidence("gnupg-invocations", records)
            self.case.check("keyrings-confined", all(item["valid"] and item["all_confined"] and item["all_match"]
                            and item["autostart_disabled"] for item in records.values()))
        finally:
            closed = keys.close()
            self.case.add_evidence("recipient-agent-close", closed)
        self.case.check("agents-closed", closed["clean"])

    def add_recipient(self, root, old, new, other_environment):
        source, encrypted, copy = root / "plain", root / "original", root / "added"
        original, restored = root / "old.out", root / "new.out"
        atomic_bytes(source, SAMPLE)
        self.run("encrypt-original", "encrypt", "--recipient", old, source, encrypted)
        cipher = _private(encrypted)
        body = _encrypted_body(cipher, 1)
        self.case.check("private-cipher", bool(body))
        self.run("add-recipient", "recipientSet", "--add", "--recipient", new, encrypted, copy)
        self.case.check("same-encrypted-payload", _encrypted_body(_private(copy), 2) == body)
        self.run("decrypt-old", "decrypt", copy, original)
        self.run("decrypt-new", "decrypt", copy, restored, environment=other_environment)
        self.case.check("both-restore-input", _private(original) == SAMPLE == _private(restored))
        self.case.check("source-preserved", _private(encrypted) == cipher and _private(source) == SAMPLE)

    def sign(self, root, signer, other, *, key=None):
        source, changed, signature = root / "plain", root / "changed", root / "detached"
        atomic_bytes(source, SAMPLE)
        atomic_bytes(changed, SAMPLE[:-1] + b"!")
        private = ["--private-key", key] if key else []
        roots = ["--ca-file", signer] if key else []
        self.run("sign", "signatureCreate", "--signer", signer, *private, source, signature)
        signed = _private(signature)
        self.case.check("signature-private", bool(signed) and signed != SAMPLE)
        self.run("verify", "signatureVerify", "--signer", signer, *roots, source, signature)
        self.run("reject-signer", "signatureVerify", "--signer", other, *roots, source, signature)
        self.run("reject-change", "signatureVerify", "--signer", signer, *roots, changed, signature)
        self.case.check("source-preserved", _private(source) == SAMPLE and _private(signature) == signed)

    def replace(self, root, old, new, *, other_environment=None):
        source, encrypted, copy = root / "plain", root / "original", root / "copy"
        first, second, metadata = root / "old.pub", root / "new.pub", root / "metadata"
        original, restored = root / "original.out", root / "copy.out"
        atomic_bytes(source, SAMPLE)
        for label, key, output, env in (("export-old", old, first, self.environment),
                                        ("export-new", new, second, other_environment)):
            if self.method == "openssl":
                option = ["--certificate", key.with_suffix(".crt")]
            elif self.method == "gnupg":
                option = [key]
            else:
                option = ["--private-key", key]
            self.run(label, "recipientExport", *option, "--output", output, environment=env)
        left, right = _private(first), _private(second)
        header = {"openssl": b"-----BEGIN CERTIFICATE-----", "gnupg": b"-----BEGIN PGP PUBLIC KEY BLOCK-----",
                  "age": b"age1pq1"}[self.method]
        self.case.check("public-keys-distinct", left != right and all(public.startswith(header) for public in (left, right)))
        match, mismatch = (old, new) if self.method == "gnupg" else (first, second)
        self.run("check-pair", "check", "--private-key", old, "--recipient", match)
        self.run("reject-mismatch", "check", "--private-key", old, "--recipient", mismatch)
        self.run("encrypt-original", "encrypt", "--recipient", first, source, encrypted)
        cipher = _private(encrypted)
        self.case.check("private-cipher", bool(cipher) and cipher != SAMPLE)
        self.run("read-metadata", "metadataDump", "--json", encrypted, capture=metadata)
        record = _private_json(metadata)
        if self.method == "gnupg":
            self.case.add_evidence("packet-types", packet_types(record))
        self.case.check("unverified-metadata", _metadata(record, len(cipher)))
        before, after = ["--private-key", old], ["--private-key", new]
        if self.method == "openssl":
            before += ["--certificate", first]
            after += ["--certificate", second]
        elif self.method == "gnupg":
            before, after = [], []
        self.run("replace-recipient", "recipientSet", *before, "--recipient", second, encrypted, copy)
        self.case.check("distinct-copy", _private(copy) not in (b"", SAMPLE, cipher))
        self.run("check-new", "check", *after, copy, environment=other_environment)
        self.run("reject-old", "check", *before, copy)
        self.run("decrypt-copy", "decrypt", *after, copy, restored, environment=other_environment)
        self.run("decrypt-original", "decrypt", *before, encrypted, original)
        self.case.check("both-restore-input", _private(original) == SAMPLE == _private(restored))
        self.case.check("source-preserved", _private(encrypted) == cipher and _private(source) == SAMPLE)


def cli_actions(case, inputs, identity, state):
    if (identity.system != helper_system(identity.host_id)
            or not any(matches_recipe(case, recipe) for recipe in cli_action_recipes(identity.host_id))
            or not identity.uid or os.geteuid() != identity.uid):
        raise ValueError("A02 requires the installed login-user CLI and the frozen native recipe")
    binary = installed_candidate(case, state)
    variant = case.recipe["parameters"]["variant"]
    environment = private_environment(case, inputs)
    with private_payload(case) as payload:
        if variant == "session":
            if not _idle_sessions(case, inputs, identity, environment):
                case.block("setup", {"capability": "idle-session-tracking", "available": False})
            for label, args in (("list-text", []), ("list-json", ["list", "--json"]),
                                ("status-unknown", ["status", str(payload / "absent"), "--json"])):
                result = case.private_operation(label, [binary, "session", *args], case.work, environment, inputs)
                _check_result(case, label, result)
        elif variant == "age-benchmark":
            path = payload / "benchmark"
            _Files(case, inputs, binary, environment).run("benchmark-json", "benchmark", "--json", capture=path)
            case.check("one-file-round-trip", _benchmark(path, identity.system))
        elif variant == "age-recipients":
            _Files(case, inputs, binary, environment).age(payload)
        elif case.recipe["parameters"]["backend"] == "openssl":
            _Files(case, inputs, binary, environment).openssl(payload, variant)
        elif case.recipe["parameters"]["backend"] == "gnupg":
            _Files(case, inputs, binary, environment).gnupg(payload, variant)
        else:
            _shredder(case, inputs, binary, environment, variant)
        observed = installed_package_unchanged(state)
        case.add_evidence("installed-source-final", observed)
        case.check("installed-source-unchanged", observed["bytes_match"] and observed["admin_owned"])
