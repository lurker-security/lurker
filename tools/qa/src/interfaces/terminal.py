"""Launch a private credential channel and observe a detached terminal guardian."""

from datetime import timedelta
import json
from pathlib import Path
import subprocess
import time

from lurker_lab.common.transport.jobs import birth_signature
from lurker_lab.common.records import atomic_bytes, atomic_json, json_bytes, read_json, sha256_file
from lurker_lab.common.source import private_directory
from lurker_lab.common.commands import BUILD_ENVIRONMENT, utc_now, utc_text
from lurker_lab.suites.schema import digest, integer, sequence, text, timestamp
from .generated_passphrase import PASSPHRASES
from .terminal_worker import WITHHELD_LOG, output_options, redact
from .terminal_credentials import TERMINAL_INPUT_ERROR, encode_terminal_credentials
from lurker_lab.suites.storage.storage_commands import storage_cli_command
from lurker_lab.suites.storage.storage_prompts import storage_prompt_sequence, validate_linux_prompt_context
from lurker_lab.suites.storage.tcrypt_header import COMPACT_CHECKS, HEADER_CHECKS, TCRYPT_CIPHERS, expected_tcrypt_header
from lurker_lab.suites.storage.veracrypt_device_confirmation import verify_veracrypt_quick_format_loop


_guardians = {}


def retained_guardians():
    active = []
    for pid, process in list(_guardians.items()):
        if process.poll() is None:
            active.append(pid)
        else:
            del _guardians[pid]
    return active


def execute_terminal(argv, cwd, environment, root, timeout_seconds, round_deadline, *, prompts, credentials, python,
                     tools_archive, tools_sha256, withhold_output=False, diagnostics=None, storage_context=None,
                     output_profile=None, credential_mode=None, owned_quick_format_image=None, managed=False):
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
    if owned_quick_format_image is not None:
        if not withhold_output or storage_context is not None or credential_mode is not None:
            raise ValueError('VeraCrypt quick format requires the private owned-device terminal')
        verify_veracrypt_quick_format_loop(argv, owned_quick_format_image)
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
    if not isinstance(environment, dict) or set(environment) - BUILD_ENVIRONMENT:
        raise ValueError("terminal environment contains an unapproved variable")
    for value in environment.values():
        if not isinstance(value, str) or "\x00" in value:
            raise ValueError("terminal environment must contain strings without NUL")
    public=[*argv,*environment.values(),*prompts,str(cwd),str(root),str(python),str(tools_archive)]
    if any(form in value for secret in values if secret for form in
           (secret, json.dumps(secret)[1:-1]) for value in public):
        raise ValueError("a terminal credential cannot occur in public command inputs")
    if sha256_file(tools_archive) != digest(tools_sha256):
        raise ValueError("terminal guardian differs from the frozen tool archive")
    started = utc_now()
    beginning = time.monotonic()
    deadline = min(started + timedelta(seconds=timeout_seconds), timestamp(round_deadline))
    if deadline <= started:
        raise ValueError("round deadline has passed; no terminal command was launched")
    root = Path(root)
    private_directory(root.parent)
    root.mkdir(mode=0o700)
    actual_env = environment | {"LC_ALL": "C", "LANG": "C", "TZ": "UTC", "TERM": "dumb"}
    intent = {"schema": 1, "argv": argv, "cwd": str(Path(cwd).resolve()), "environment": actual_env, "prompts": prompts,
              "started": utc_text(started), "deadline": utc_text(deadline), "timeout_seconds": timeout_seconds,
              "credentials": "private-control-pipe" if credentials else "none", "tools_sha256": tools_sha256, **options}
    if storage_context is not None:intent['storage_context']=storage_context
    if managed:
        intent['managed'] = True
    if credential_mode is not None:intent['credential_mode']=credential_mode
    if owned_quick_format_image is not None:intent['owned_quick_format_image']=owned_quick_format_image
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
    grace = 6 if managed else 3
    observation_deadline = time.monotonic() + max(0, (deadline - utc_now()).total_seconds()) + grace
    result_path = root / "result.json"
    while not result_path.is_file() and time.monotonic() < observation_deadline:
        if process.poll() is not None:
            break
        time.sleep(0.01)
    result = read_json(result_path) if result_path.is_file() else None
    valid = (bool(identity["signature"]) and isinstance(result, dict) and result.get("schema") == 1 and result.get("guardian") == identity
             and result.get("deadline") == intent["deadline"] and result.get("log") == str(root / "terminal.log"))
    if withhold_output and valid:
        matches = result.get('diagnostics')
        valid = (result.get('output_policy') == 'withhold' and isinstance(matches, dict)
                 and matches.keys() == options['diagnostics'].keys() and all(type(value) is bool for value in matches.values()))
        if 'error_terms' in result:
            from .product_errors import exited_during_prompts, valid_terms
            valid = valid and valid_terms(result['error_terms']) and (
                (result.get('protocol_valid') is True and bool(result.get('exit'))) or exited_during_prompts(result))
    if output_profile in PASSPHRASES and valid:
        valid = type(result.get('generated_passphrase_valid')) is bool
    if output_profile == 'tcrypt-header' and valid:
        header = result.get('tcrypt_header')
        checks = result.get('tcrypt_checks')
        valid = (isinstance(checks, dict) and checks.keys() in (HEADER_CHECKS, COMPACT_CHECKS)
                 and all(type(v) is bool for v in checks.values()) and all(checks.values()) == (header is not None))
        valid = valid and 'tcrypt_header' in result and (header is None or (
            isinstance(header, dict) and header.get('cipher') in TCRYPT_CIPHERS
            and json_bytes(header) == json_bytes(expected_tcrypt_header(header['cipher'], compact=checks.keys() == COMPACT_CHECKS))
        ))
    if not valid:
        result = {"schema": 1, "status": "observer-timeout", "exit": None, "protocol_valid": False,
                  "protocol_error": "guardian-observation-unavailable", "prompts": 0, "started": intent["started"],
                  "ended": utc_text(utc_now()), "deadline": intent["deadline"],
                  "duration_ms": max(0, int((time.monotonic() - beginning) * 1000)),
                  "guardian": identity, "process": read_json(root / "child.json") if (root / "child.json").is_file() else identity,
                  "retained": True, "captured_native_bytes": 0}
        data = b"terminal guardian observation unavailable; retain original ownership\n"
    else:
        data = WITHHELD_LOG if withhold_output else Path(result["log"]).read_bytes()
    if withhold_output:
        data = WITHHELD_LOG
        result = result | {'output_policy': 'withhold'}
        result.setdefault('diagnostics', {name: None for name in options['diagnostics']})
        if output_profile in PASSPHRASES:
            result.setdefault('generated_passphrase_valid', False)
        if output_profile == 'tcrypt-header':
            result.setdefault('tcrypt_header', None)
    if not result["retained"]:
        try:
            process.wait(timeout=max(0, observation_deadline - time.monotonic()))
            del _guardians[process.pid]
        except subprocess.TimeoutExpired:
            result = result | {"status": "observer-timeout", "protocol_valid": False, "protocol_error": "guardian-exit-unconfirmed", "retained": True}
    destination = root / "observed.log"
    atomic_bytes(destination, redact(data, credentials))
    result = result | {"argv": argv, "log": str(destination)}
    atomic_json(root / "observation.json", result)
    return result
