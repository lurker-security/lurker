"""Launch a private credential channel and observe a detached terminal guardian."""

from datetime import timedelta
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import time

from lurker_lab.common.transport.jobs import birth_signature
from lurker_lab.common.records import atomic_bytes, atomic_json, bounded_regular_file, json_bytes, load_json, sha256_file
from lurker_lab.common.source import private_directory
from lurker_lab.common.commands import command_environment, utc_now, utc_text
from lurker_lab.suites.schema import digest, integer, sequence, text, timestamp
from .generated_passphrase import PASSPHRASES
from .session_output import SESSION_LISTS
from .terminal_worker import MAX_TRANSCRIPT, WITHHELD_LOG, output_options, redact
from .terminal_credentials import TERMINAL_INPUT_ERROR, encode_terminal_credentials
from lurker_lab.suites.storage.storage_commands import storage_cli_command
from lurker_lab.suites.storage.storage_prompts import storage_prompt_sequence, validate_linux_prompt_context
from lurker_lab.suites.storage.tcrypt_header import COMPACT_CHECKS, HEADER_CHECKS, TCRYPT_CIPHERS, expected_tcrypt_header


# Fit both waits inside the executor's 15-second observation allowance.
RECEIPT_GRACE = 9
GUARDIAN_EXIT_GRACE = 5
_guardians = {}


def retained_guardians():
    active = []
    for pid, process in list(_guardians.items()):
        if process.poll() is None:
            active.append(pid)
        else:
            del _guardians[pid]
    return active


def _record(root, name):
    return load_json(bounded_regular_file(root / name, 4 * 1024**2))


def _birth(record):
    if (not isinstance(record, dict) or set(record) != {"pid", "signature", "signature_tz"}
            or record["signature_tz"] != "UTC" or not text(record["signature"]).strip()):
        raise ValueError("Missing terminal birth identity")
    integer(record["pid"], 2)
    return record


def _terminal_log(path):
    # A successful public command can leave an empty log. Redaction replaces
    # invalid UTF-8 bytes and may expand a trailing partial credential.
    limit = 3 * MAX_TRANSCRIPT + len(b"[REDACTED]")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_nlink != 1 or info.st_size > limit):
            raise ValueError("Unsafe terminal log")
        data = stream.read(limit + 1)
        if len(data) != info.st_size:
            raise ValueError("Terminal log changed")
        return data


def _valid_output(result, intent):
    output_profile = intent.get("output_profile")
    valid = result.get("output_policy") == intent.get("output_policy")
    if valid and intent.get("output_policy") == "withhold":
        matches = result.get('diagnostics')
        valid = (isinstance(matches, dict)
                 and matches.keys() == intent['diagnostics'].keys() and all(type(value) is bool for value in matches.values()))
        if 'error_terms' in result:
            from .product_errors import exited_during_prompts, valid_terms
            valid = valid and valid_terms(result['error_terms']) and (
                (result.get('protocol_valid') is True and bool(result.get('exit'))) or exited_during_prompts(result))
    if output_profile in PASSPHRASES and valid:
        valid = type(result.get('generated_passphrase_valid')) is bool
    if output_profile in SESSION_LISTS and valid:
        valid = type(result.get('session_list_valid')) is bool
    if output_profile == 'tcrypt-header' and valid:
        header = result.get('tcrypt_header')
        checks = result.get('tcrypt_checks')
        valid = (isinstance(checks, dict) and checks.keys() in (HEADER_CHECKS, COMPACT_CHECKS)
                 and all(type(v) is bool for v in checks.values()) and all(checks.values()) == (header is not None))
        valid = valid and 'tcrypt_header' in result and (header is None or (
            isinstance(header, dict) and header.get('cipher') in TCRYPT_CIPHERS
            and json_bytes(header) == json_bytes(expected_tcrypt_header(header['cipher'], compact=checks.keys() == COMPACT_CHECKS))
        ))
    return valid


def _receipt(root, intent, identity):
    result = _record(root, "result.json")
    if (not isinstance(result, dict) or integer(result["schema"]) != 1
            or json_bytes(_record(root, "intent.json")) != json_bytes(intent)
            or _birth(result["guardian"]) != identity
            or _birth(_record(root, "launcher.json")) != identity
            or _birth(_record(root, "guardian.json")) != identity
            or _birth(result["process"]) != _birth(_record(root, "child.json"))
            or result["process"]["pid"] == identity["pid"]):
        raise ValueError("Terminal receipt differs from the launch")
    started, ended = timestamp(result["started"]), timestamp(result["ended"])
    deadline = timestamp(intent["deadline"])
    status, error, code = result["status"], result["protocol_error"], result["exit"]
    if (result["deadline"] != intent["deadline"] or not timestamp(intent["started"]) <= started < deadline
            or not started <= ended <= utc_now() or integer(result["captured_native_bytes"]) > MAX_TRANSCRIPT
            or integer(result["prompts"]) > len(intent["prompts"])
            or type(result["retained"]) is not bool or type(result["terminal_eof"]) is not bool
            or (code is not None and (type(code) is not int or not -255 <= code <= 255))
            or (not result["retained"] and (code is None or not result["terminal_eof"]))):
        raise ValueError("Terminal observation is incomplete or inconsistent")
    duration = integer(result["duration_ms"])
    if status == "completed":
        if (error is not None or result["protocol_valid"] is not True or code is None
                or ended > deadline or duration > round((deadline - started).total_seconds() * 1000)):
            raise ValueError("Unconfirmed or late command completion")
    elif (result["protocol_valid"] is not False or not text(error)
          or status != ("timeout" if error == "deadline" else "protocol-error")
          or (status == "timeout" and ended < deadline)):
        raise ValueError("Terminal failure differs from the protocol observation")
    path = root / "terminal.log"
    data = _terminal_log(path)
    if (result["log"] != str(path) or result["terminal_log_sha256"] != hashlib.sha256(data).hexdigest()
            or not _valid_output(result, intent)
            or (intent.get("output_policy") == "withhold" and data != WITHHELD_LOG)):
        raise ValueError("Terminal log differs from the guardian receipt")
    return result, data


def execute_terminal(argv, cwd, environment, root, timeout_seconds, round_deadline, *, prompts, credentials, python,
                     tools_archive, tools_sha256, withhold_output=False, diagnostics=None, storage_context=None,
                     output_profile=None, credential_mode=None, managed=False):
    sequence(argv, text)
    sequence(prompts, text)
    integer(timeout_seconds, 1)
    options = output_options(withhold_output, diagnostics, output_profile)
    if not argv or not Path(argv[0]).is_absolute() or not Path(python).is_absolute():
        raise ValueError("terminal commands require resolved absolute executables")
    values = encode_terminal_credentials(credentials, credential_mode, withhold_output)
    if len(values) != len(prompts):
        raise ValueError(TERMINAL_INPUT_ERROR)
    if any(not prompt.isascii() or len(prompt) > 256 for prompt in prompts):
        raise ValueError("terminal prompts must be bounded ASCII literals")
    if storage_context is not None:
        if credential_mode is not None:
            raise ValueError('Linux storage terminal requires its ordinary credential input')
        storage_context=validate_linux_prompt_context(storage_context)
        expected=storage_prompt_sequence(storage_context)
        if (not withhold_output or prompts!=expected or len(set(credentials))!=1 or len(credentials[0])>64
                or ('lease_tools' in storage_context and argv[0]!='/usr/lib/lurker/bin/lurker')
                or argv!=storage_cli_command(storage_context['host'],argv[0],storage_context['action'],
                                            storage_context['image'],storage_context['mountpoint'],
                                            filesystem=storage_context.get("filesystem"),
                                            create_profile=storage_context.get('create_profile'),
                                            open_backend=storage_context.get('open_backend'),
                                            replace_existing='replace_source' in storage_context)):
            raise ValueError('Linux storage terminal requires its exact frozen command, private output and prompt sequence')
        encoded_context=json_bytes(storage_context)
        if any(form in encoded_context for secret in credentials for form in
               (secret,json.dumps(secret.decode('ascii'))[1:-1].encode('ascii'))):
            raise ValueError('a terminal credential cannot occur in public storage context')
    actual_env = command_environment(environment)
    public=[*argv,*environment.values(),*prompts,str(cwd),str(root),str(python),str(tools_archive)]
    if any(form in value for secret in values if secret for form in
           (secret, json.dumps(secret)[1:-1]) for value in public):
        raise ValueError("a terminal credential cannot occur in public command inputs")
    if sha256_file(tools_archive) != digest(tools_sha256):
        raise ValueError("terminal guardian differs from the frozen tool archive")
    started = utc_now()
    beginning = time.monotonic()
    round_end = timestamp(round_deadline)
    deadline = min(started + timedelta(seconds=timeout_seconds), round_end)
    if deadline <= started:
        raise ValueError("round deadline has passed; no terminal command was launched")
    root = Path(root)
    private_directory(root.parent)
    root.mkdir(mode=0o700)
    intent = {"schema": 1, "argv": argv, "cwd": str(Path(cwd).resolve()), "environment": actual_env, "prompts": prompts,
              "started": utc_text(started), "deadline": utc_text(deadline), "timeout_seconds": timeout_seconds,
              "credentials": "private-control-pipe" if credentials else "none", "tools_sha256": tools_sha256, **options}
    if storage_context is not None:intent['storage_context']=storage_context
    if managed:
        intent['managed'] = True
    if credential_mode is not None:intent['credential_mode']=credential_mode
    atomic_json(root / "intent.json", intent)
    code = "import sys;sys.path.insert(0,sys.argv.pop(1));from lurker_lab.suites.interfaces.terminal_worker import main;raise SystemExit(main())"
    with (root / "guardian.log").open("xb") as output:
        process = subprocess.Popen([python, "-c", code, str(tools_archive), str(root)], stdin=subprocess.PIPE,
                                   stdout=output, stderr=subprocess.STDOUT, cwd=cwd, env=actual_env, start_new_session=True, close_fds=True)
    identity = {"pid": process.pid, "signature": birth_signature(process.pid, 'UTC'), "signature_tz": 'UTC'}
    atomic_json(root / "launcher.json", identity)
    _guardians[process.pid] = process
    # Only credentials cross this pipe. They never enter a request file or argv.
    process.stdin.write(json_bytes(values))
    process.stdin.close()
    round_limit = beginning + (round_end - started).total_seconds()
    receipt_limit = min(round_limit, beginning + (deadline - started).total_seconds() + RECEIPT_GRACE)
    while (remaining := receipt_limit - time.monotonic()) > 0:
        if process.poll() is not None or os.path.lexists(root / "result.json"):
            break
        time.sleep(min(0.01, remaining))
    observed = time.monotonic()
    exit_limit = min(round_limit, observed + GUARDIAN_EXIT_GRACE)
    try:
        if observed > receipt_limit:
            raise TimeoutError("Terminal receipt publication exceeded its limit")
        result, data = _receipt(root, intent, identity)
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        try:
            child = _birth(_record(root, "child.json"))
        except (OSError, ValueError, TypeError, KeyError, RecursionError):
            child = identity
        result = {"schema": 1, "status": "observer-timeout", "exit": None, "protocol_valid": False,
                  "protocol_error": "guardian-observation-unavailable", "prompts": 0, "started": intent["started"],
                  "ended": utc_text(utc_now()), "deadline": intent["deadline"],
                  "duration_ms": max(0, int((time.monotonic() - beginning) * 1000)),
                  "guardian": identity, "process": child,
                  "retained": True, "captured_native_bytes": 0}
        data = b"terminal guardian observation unavailable; retain original ownership\n"
    if withhold_output:
        data = WITHHELD_LOG
        result = result | {'output_policy': 'withhold'}
        result.setdefault('diagnostics', {name: None for name in options['diagnostics']})
        if output_profile in PASSPHRASES:
            result.setdefault('generated_passphrase_valid', False)
        if output_profile in SESSION_LISTS:
            result.setdefault('session_list_valid', False)
        if output_profile == 'tcrypt-header':
            result.setdefault('tcrypt_header', None)
    if not result["retained"]:
        try:
            exit_code = process.wait(timeout=max(0, exit_limit - time.monotonic()))
        except subprocess.TimeoutExpired:
            exit_code = None
        else:
            del _guardians[process.pid]
        if exit_code is None or time.monotonic() > exit_limit:
            result = result | {"status": "observer-timeout", "protocol_valid": False, "protocol_error": "guardian-exit-unconfirmed", "retained": True}
        elif exit_code != 0:
            result = result | {"status": "protocol-error", "protocol_valid": False, "protocol_error": "guardian-exit-failed",
                               "guardian_exit": exit_code, "retained": True}
    destination = root / "observed.log"
    atomic_bytes(destination, redact(data, credentials))
    result = result | {"argv": argv, "log": str(destination)}
    atomic_json(root / "observation.json", result)
    return result
