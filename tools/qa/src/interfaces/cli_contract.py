"""A01 checks the public CLI syntax of each installed subcommand."""

from pathlib import Path
import re

from lurker_lab.suites.cases import matches_recipe
from lurker_lab.suites.packages.installed import installed_candidate, private_environment
from lurker_lab.suites.planning.catalog import assertion, key_for
from .helper_recipe import helper_system
from .private_cleanup import private_payload


OPERATION = "cli-contract"
VAULTS = "luks1 luks2 veracrypt apple geli cgd softraid"
FOLDERS = "gocryptfs cryfs cryptomator pefs"
FILES = "age gnupg openssl"
STORAGE = VAULTS + " " + FOLDERS
ALL = STORAGE + " " + FILES
BACKUP = "luks1 luks2 veracrypt geli cgd " + FOLDERS
CHARACTER_SETS = "uppercase lowercase numbers special-characters space"
FLAGS = {"no-mount", "passphrase", "force", "json", "upgrade-kdf", "add", *CHARACTER_SETS.split()}
ALIASES = {"open": "mount", "close": "unmount"}
HINTS = {"color": "auto|always|never", "mode": "privileged|unprivileged", "cipher": "aes|serpent|twofish",
         "key-slot": "N", "new-key-slot": "N", "length": "N", "timeout": "SECONDS"}
DEFAULTS = {"Linux": ("luks2", "btrfs"), "Darwin": ("apple", "apfs"), "FreeBSD": ("geli", "ufs2"),
            "NetBSD": ("cgd", "ufs2"), "OpenBSD": ("softraid", "ufs2"), "DragonFly": ("luks1", "ufs1")}

# Keep the operands, options and methods independent of the installed help.
COMMANDS = {
    "create": ("SOURCE", "method mode size filesystem cipher key-file force", STORAGE),
    "open": ("SOURCE MOUNTPOINT", "method mode no-mount key-file tag", STORAGE),
    "close": ("TARGET", "method mode tag force timeout", STORAGE),
    "encrypt": ("INPUT OUTPUT", "method passphrase passphrase-file key-file recipient force", FILES),
    "decrypt": ("INPUT OUTPUT", "method passphrase passphrase-file key-file private-key certificate force", FILES),
    "session": ("[list | status TARGET]", "json", STORAGE),
    "addKey": ("SOURCE", "method new-key-slot key-file new-key-file", "luks1 luks2 geli"),
    "removeKey": ("SOURCE", "method key-slot key-file", "luks1 luks2 geli"),
    "changeKey": ("SOURCE", "method key-slot key-file new-key-file upgrade-kdf recovery-key",
                  VAULTS + " gocryptfs cryptomator"),
    "testKey": ("SOURCE", "method key-slot key-file", "luks1 luks2 veracrypt apple geli pefs"),
    "generatePassphrase": ("", "length " + CHARACTER_SETS, ALL),
    "generateKeyFile": ("FILE", "", "luks1 luks2 veracrypt geli pefs openssl"),
    "generateKeyPair": ("", "method output user-id", FILES),
    "metadataDump": ("SOURCE", "method json", "luks1 luks2 veracrypt apple geli cgd " + FOLDERS + " " + FILES),
    "metadataBackup": ("SOURCE", "method output", BACKUP),
    "metadataRestore": ("SOURCE", "method input", BACKUP),
    "metadataRepair": ("SOURCE", "method", "luks1 luks2"),
    "recipientExport": ("[FPR]", "method private-key certificate output", FILES),
    "recipientSet": ("INPUT OUTPUT", "method passphrase passphrase-file key-file private-key certificate recipient add", FILES),
    "signatureCreate": ("INPUT SIGNATURE", "method signer private-key", "gnupg openssl"),
    "signatureVerify": ("INPUT SIGNATURE", "method signer ca-file", "gnupg openssl"),
    "benchmark": ("", "method json", ALL),
    "check": ("[SOURCE]", "method backup recipient private-key certificate passphrase passphrase-file key-file",
              "luks1 luks2 veracrypt apple geli cgd " + FOLDERS + " " + FILES),
    "scramble": ("FILE", "", ""),
    "shred": ("FILE", "", ""),
}

# Exercise a separate argument rule. Each request stops before a write or authorization.
FILE_REQUIRED = "Choose one regular file without symbolic or additional hard links."
MODE_REQUIRED = "--mode requires a regular file vault."
SLOT_RANGE = "Slot must be in 0–31."
RULES = {
    "create": ("--size 1GiB .", "Choose a regular file or native device. Directory creation requires a directory method."),
    "open": ("--no-mount --mode=unprivileged missing", MODE_REQUIRED),
    "close": ("--mode privileged --method apple missing", "--mode applies only to LUKS and VeraCrypt file vaults."),
    "encrypt": ("--method age --recipient one --recipient=two -- -input", "Invalid arguments for encrypt. Run lurker encrypt --help."),
    "decrypt": ("--method age --passphrase-file key in out", "--passphrase-file is GnuPG-only."),
    "session": ("status --json", "Invalid arguments for session. Run lurker session --help."),
    "addKey": ("--new-key-slot 32 --key-file old --new-key-file new missing", SLOT_RANGE),
    "removeKey": ("--method luks2 missing", "removeKey requires --key-slot."),
    "changeKey": ("--key-slot 32 --upgrade-kdf missing", SLOT_RANGE),
    "testKey": ("--key-slot -1 missing", SLOT_RANGE),
    "generatePassphrase": ("--color=bad", "Choose --color auto, always or never."),
    "generateKeyFile": ("--method age key", "Invalid option --method. Run lurker help."),
    "generateKeyPair": ("--method age", "generateKeyPair requires --output."),
    "metadataDump": ("--json=1 missing", "--json takes no value."),
    "metadataBackup": ("--method luks2 missing", "metadataBackup requires --output."),
    "metadataRestore": ("missing", "metadataRestore requires --input."),
    "metadataRepair": ("--method luks1 --method=luks2 missing", "Duplicate --method."),
    "recipientExport": ("--method age fingerprint", "Use named key and output options."),
    "recipientSet": ("--method age --add --recipient one in out", "--add is GnuPG-only."),
    "signatureCreate": ("--method gnupg in sig", "signatureCreate requires --signer."),
    "signatureVerify": ("--method openssl --ca-file roots in sig", "signatureVerify requires --signer."),
    "benchmark": ("--method", "--method needs a value."),
    "check": ("--method age --recipient one in", "Check recipients separately from encrypted files."),
    "scramble": (".", FILE_REQUIRED),
    "shred": (".", FILE_REQUIRED),
}


def _expected_help(name):
    operands, options, methods = COMMANDS[name]
    if not methods:
        return {"usage": f"lurker {name} FILE", "warning": True, "options": []}
    hints = []
    for key in (options + " color").split():
        hint = HINTS.get(key, key.replace("-", "_").upper())
        hints.append("--" + key + ("" if key in FLAGS else " " + hint))
    return {"usage": f"lurker {name} [OPTIONS] {operands}".rstrip(), "methods": sorted(methods.split()),
            "options": sorted(hints)}


def _read_help(content):
    lines = content.splitlines()
    if len(lines) < 2 or not lines[1].strip():
        return None
    options = [line.strip().partition(" (")[0] for line in lines if line.lstrip().startswith("--")]
    result = {"usage": lines[0].rstrip(), "options": sorted(options)}
    if "Methods" not in lines:
        return result | {"warning": "This cannot be undone." in content and "Type the action name" in content}
    start = lines.index("Methods") + 1
    if "Options" in lines[start:]:
        return result | {"methods": sorted(" ".join(lines[start:lines.index("Options", start)]).split())}
    return None


def _refusals(name, system):
    # The CLI reads all options before it checks the operand count. Three
    # operands force an error before the CLI can start an operation.
    operands, options, methods = COMMANDS[name]
    method, filesystem = DEFAULTS[system]
    if "method" in options and method not in methods.split():
        method = methods.split()[0]
    values = {"method": method, "size": "512MiB", "filesystem": filesystem,
              "cipher": "aes", "mode": "privileged", "key-slot": "0", "new-key-slot": "1", "timeout": "5",
              "length": "16"}
    args = ["--" + key + ("" if key in FLAGS else "=" + values.get(key, "sample")) for key in options.split()]
    invalid = f"Invalid arguments for {name}. Run lurker {name} --help."
    yield "option-syntax", [name, "--color=never", *args, "--", "-one", "two", "three"], invalid
    if operands and not operands.startswith("["):
        minimum = min(len(form.split()) for form in operands.split(" / "))
        yield "missing-operand", [name] + ["missing"] * (minimum - 1), invalid
    yield "unknown-option", [name, "--qa-invalid"], "Invalid option --qa-invalid. Run lurker help."
    arguments, error = RULES[name]
    yield "argument-rule", [name, *arguments.split()], error
    if name in {"encrypt", "generateKeyPair", "recipientExport", "recipientSet", "signatureCreate", "signatureVerify"}:
        paths = [] if name in {"generateKeyPair", "recipientExport"} else ["in", "out"]
        yield "missing-method", [name, *paths], f"{name} requires --method."
    if name == "open":
        yield "unlock-with-mountpoint", [name, "--no-mount", "vault", "view"], (
            "--no-mount requires a vault source without a mountpoint.")
    if name == "close":
        yield "timeout-without-method", [name, "--timeout", "5", "vault"], "close requires --method."
    if name == "generatePassphrase":
        for value in ("0", "4097"):
            yield "length-" + value, [name, "--length=" + value], "Choose a length from 1 to 4096 characters."
        yield "space-only", [name, "--space"], "Select another character set with spaces."
        yield "too-short", [name, "--length=1", "--lowercase", "--numbers"], (
            "Allow at least one character per selected set.")


def _probes(name, system):
    for label, args, error in _refusals(name, system):
        yield label, args, error
        if name in ALIASES:
            yield "alias-" + label, [ALIASES[name], *args[1:]], error


def _command(label, code, output):
    return assertion(label, {"status": "completed", "exit": code, "output": output})


def _recipe(host, name):
    system = helper_system(host)
    key = key_for(host, "A01").split("/")
    key[7], key[-1] = "cli", re.sub(r"([A-Z])", r"-\1", name).lower()
    checks = [assertion("installed-artifact-match")]
    if name == "create":
        checks.extend((_command("help-actions", 0, sorted(COMMANDS)), _command("version-format", 0, True)))
    checks.append(_command("subcommand-help", 0, _expected_help(name)))
    if name in ALIASES:
        checks.append(_command("alias-help", 0, _expected_help(name)))
    parameters = {"action": name}
    for label, _, error in _probes(name, system):
        line = "lurker: " + error
        if name == "generatePassphrase":
            parameters.setdefault("private_diagnostics", {})[label] = {"error": {"line": line}}
            checks.append(_command(label, 1, {"protocol_valid": True, "error": True, "single_line": True}))
        else:
            checks.append(_command(label, 1, line))
    checks.extend((assertion("no-files-written", {"payload": 0, "home": 0, "tmp": 0}), assertion("cleanup-complete")))
    return {"schema": 1, "key": "/".join(key), "id": "A01", "host": host, "suite": "smoke",
            "operation": OPERATION, "artifact_kind": "installed", "timeout_seconds": 30,
            "requires": [key_for(host, "B05")], "fixture": "installed", "privilege": "login-user",
            "phase": "exercise", "cleanup": "private-files-removed", "parameters": parameters, "assertions": checks}


def cli_contract_recipes(host):
    return [_recipe(host, name) for name in COMMANDS]


def cli_contract(case, inputs, identity, state):
    name = case.recipe["parameters"]["action"]
    if (name not in COMMANDS or identity.system != helper_system(identity.host_id)
            or not matches_recipe(case, _recipe(identity.host_id, name))):
        raise ValueError("A01 requires the fixed CLI recipe for this host")
    binary = installed_candidate(case, state)
    environment = private_environment(case, inputs)

    def run(label, args, parse):
        if label in case.recipe["parameters"].get("private_diagnostics", {}):
            result = case.private_operation(label, [binary, *args], payload, environment, inputs)
            line = case.recipe["parameters"]["private_diagnostics"][label]["error"]["line"]
            output = {"protocol_valid": result["protocol_valid"], "error": result["diagnostics"]["error"],
                      "single_line": result["captured_native_bytes"] in (len(line) + 1, len(line) + 2)}
        else:
            result = case.operation(label, [binary, *args], payload, environment)
            output = parse(Path(result["log"]).read_text(encoding="utf-8"))
        observed = {"status": result["status"], "exit": result["exit"], "output": output}
        case.check(label, observed, argv=result["argv"], exit_value=result["exit"],
                   duration_ms=result["duration_ms"], log=result["published_log"])

    with private_payload(case, label="cli-cleanup") as payload:
        if name == "create":
            run("help-actions", ["help"], lambda s: sorted(re.findall(r"^  (\S+)\s+\S", s, re.MULTILINE)))
            run("version-format", ["--version"], lambda s: bool(re.fullmatch(r"lurker \d+\.\d+\.\d+[-+\w.]*\n", s)))
        # Keep the password generator out of every command that publishes output.
        args = ["help", name] if name == "generatePassphrase" else [name, "--help"]
        run("subcommand-help", args, _read_help)
        if name in ALIASES:
            run("alias-help", [ALIASES[name], "--help"], _read_help)
        for label, args, _ in _probes(name, identity.system):
            run(label, args, str.rstrip)
        case.check("no-files-written", {root: sum(1 for _ in (case.work / root).iterdir())
                                        for root in ("payload", "home", "tmp")})
