"""A02 checks the installed CLI with private, disposable files."""

from copy import deepcopy
from dataclasses import dataclass
import os
from pathlib import Path
import stat

from lurker_lab.common.records import atomic_bytes, bounded_regular_file, load_json
from lurker_lab.suites.file_crypto.gpg_recipients_fixture import PRIVATE_STDOUT
from lurker_lab.suites.packages.installed import installed_candidate, private_environment
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from lurker_lab.suites.planning.catalog import assertion, key_for
from .helper_recipe import helper_system
from .private_cleanup import cleanup_private_trees


OPERATION = "cli-actions"
PROMPT = "Type the action name to continue:"
LINK_ERROR = "Choose one regular file without symbolic or additional hard links."
KEY_WRITTEN = "Key material written."
SAMPLE = b"A02\x00Private file.\xff\n" * 33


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

# A command has a label, an exit code and the required text. A separate
# label checks a file or a resource. Only comparisons enter the report.
PROFILES = {
    "session": ("none", (
        ("list-text", 0, {"line": "No active sessions."}),
        ("list-json", 0, {"line": "[]"}),
        ("status-unknown", 1, "Target is untracked."),
    )),
    "age-recipients": ("age", (
        ("generate-old", 0, KEY_WRITTEN), ("generate-new", 0, KEY_WRITTEN), "private-keys-distinct",
        ("refuse-overwrite", 1, "Choose a new output file."), "key-preserved",
        *_recipient_steps(KEY_WRITTEN, "Age identity does not match recipient.", "Decrypting age file:"),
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
            if isinstance(step, str):
                checks.append(assertion(step))
                continue
            label, code, *messages = step
            diagnostics[label] = {f"text-{n}": deepcopy(text) for n, text in enumerate(messages)}
            checks.append(assertion(label, {"completed": True, "exit": code, "messages": True}))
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
    required = case.recipe["parameters"]["private_diagnostics"][label]
    observed = {"completed": result["status"] == "completed" and result["protocol_valid"] is True,
                "exit": result["exit"], "messages": result["diagnostics"] == dict.fromkeys(required, True)}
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
        root = Path(os.fsdecode(bounded_regular_file(path, 4096).rstrip(b"\n"))) / "lurker-session"
        if not root.is_absolute():
            return False
    else:
        base = Path("/run" if identity.system == "Linux" else "/var/run") / "lurker-session"
        root = base / str(identity.uid) if os.path.lexists(base) else Path("/tmp/lurker") / str(identity.uid) / "lurker-session"
    try:
        descriptor = os.open(root, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
        try:
            return os.fstat(descriptor).st_uid == identity.uid and not os.listdir(descriptor)
        finally:
            os.close(descriptor)
    except FileNotFoundError:
        return True
    except OSError:
        return False


# Give stdin a private terminal with one public answer. Keep the original
# process and output channels under the existing terminal observer.
_PUBLIC_ANSWER = """import os,sys
answer,binary,action,path=sys.argv[1:]
if action not in ('scramble','shred') or answer not in ('cancel',action):
    raise SystemExit(126)
master,slave=os.openpty()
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

    def run(label, path, answer="cancel"):
        argv = [inputs.tools["python"], "-c", _PUBLIC_ANSWER, answer, binary, action, str(path)]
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
        run("cancel", source)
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
        if stat.S_IMODE(info.st_mode) == 0o600 and info.st_uid == os.getuid() and info.st_nlink == 1:
            return bounded_regular_file(path, 1024 * 1024)
    except (OSError, ValueError):
        pass
    return b""


def _metadata(path, method, size):
    try:
        record = load_json(_private(path))
    except (ValueError, RecursionError):
        return False
    return (isinstance(record, dict) and set(record) == {"bytes", "method", "verified", "header"}
            and record["method"] == method and record["bytes"] == size and record["verified"] is False
            and record["header"] == {"armor": False, "passphrase": False})


@dataclass
class _Files:
    case: object
    inputs: object
    binary: str
    environment: dict

    @property
    def method(self):
        return self.case.recipe["parameters"]["backend"]

    def run(self, label, action, *args, capture=None):
        argv = [self.binary, action, "--method", self.method, *map(str, args)]
        if capture:
            argv = [self.inputs.tools["python"], "-c", PRIVATE_STDOUT, str(capture), *argv]
        result = self.case.private_operation(label, argv, self.case.work, self.environment, self.inputs)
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

    def replace(self, root, old, new):
        source, encrypted, copy = root / "plain", root / "original", root / "copy"
        first, second, metadata = root / "old.pub", root / "new.pub", root / "metadata"
        original, restored = root / "original.out", root / "copy.out"
        atomic_bytes(source, SAMPLE)
        self.run("export-old", "recipientExport", "--private-key", old, "--output", first)
        self.run("export-new", "recipientExport", "--private-key", new, "--output", second)
        left, right = _private(first), _private(second)
        self.case.check("public-keys-distinct", left != right and all(
            public.startswith(b"age1pq1") for public in (left, right)))
        self.run("check-pair", "check", "--private-key", old, "--recipient", first)
        self.run("reject-mismatch", "check", "--private-key", old, "--recipient", second)
        self.run("encrypt-original", "encrypt", "--recipient", first, source, encrypted)
        cipher = _private(encrypted)
        self.case.check("private-cipher", bool(cipher) and cipher != SAMPLE)
        self.run("read-metadata", "metadataDump", "--json", encrypted, capture=metadata)
        self.case.check("unverified-metadata", _metadata(metadata, self.method, len(cipher)))
        self.run("replace-recipient", "recipientSet", "--private-key", old, "--recipient", second, encrypted, copy)
        self.case.check("distinct-copy", _private(copy) not in (b"", SAMPLE, cipher))
        self.run("check-new", "check", "--private-key", new, copy)
        self.run("reject-old", "check", "--private-key", old, copy)
        self.run("decrypt-copy", "decrypt", "--private-key", new, copy, restored)
        self.run("decrypt-original", "decrypt", "--private-key", old, encrypted, original)
        self.case.check("both-restore-input", _private(original) == SAMPLE == _private(restored))
        self.case.check("source-preserved", _private(encrypted) == cipher and _private(source) == SAMPLE)


def cli_actions(case, inputs, identity, state):
    if (case.recipe not in cli_action_recipes(identity.host_id) or identity.system != helper_system(identity.host_id)
            or not identity.uid or os.geteuid() != identity.uid):
        raise ValueError("A02 requires the installed login-user CLI and the frozen native recipe")
    binary = installed_candidate(case, state)
    variant = case.recipe["parameters"]["variant"]
    environment = private_environment(case, inputs)
    payload = case.work / "payload"
    payload.mkdir(mode=0o700)
    case.cleanup = "unknown"
    try:
        if variant == "session":
            if not _idle_sessions(case, inputs, identity, environment):
                case.block("setup", {"capability": "idle-session-tracking", "available": False})
            for label, args in (("list-text", []), ("list-json", ["list", "--json"]),
                                ("status-unknown", ["status", str(payload / "absent"), "--json"])):
                result = case.private_operation(label, [binary, "session", *args], case.work, environment, inputs)
                _check_result(case, label, result)
        elif variant == "age-recipients":
            _Files(case, inputs, binary, environment).age(payload)
        else:
            _shredder(case, inputs, binary, environment, variant)
        observed = installed_package_unchanged(state)
        case.add_evidence("installed-source-final", observed)
        case.check("installed-source-unchanged", observed["bytes_match"] and observed["admin_owned"])
    finally:
        cleanup = cleanup_private_trees(case)
        case.add_evidence("private-file-cleanup", cleanup)
        case.cleanup = "clean" if cleanup["clean"] else "retained"
        if not cleanup["clean"] and not case.retained:
            case.retained.append({"kind": "private-fixture", "path": str(case.work), "reason": "ownership"})
    case.check("cleanup-complete", cleanup["clean"])
