"""Own the terminal until its direct child exits and the last writer closes."""

import errno
import copy
import os
from pathlib import Path
import pty
import select
import signal
import sys
import termios
import time

from lurker_lab.common.transport.jobs import birth_signature
from lurker_lab.common.records import atomic_bytes, atomic_json, read_json
from lurker_lab.suites.bundles import load_json
from lurker_lab.common.commands import utc_now, utc_text
from lurker_lab.suites.schema import slug, timestamp
from lurker_lab.common.checks.native_probe import NativeProbeTimeout
from lurker_lab.suites.storage.storage_prompt_authority import LinuxPromptAuthority
from lurker_lab.suites.storage.storage_create_authority import LinuxCreatePromptAuthority
from lurker_lab.suites.storage.storage_prompts import LinuxStoragePrompts
from lurker_lab.suites.storage.storage_commands import storage_cli_command
from .terminal_protocol import terminal_diagnostics, terminal_echo, terminal_prompt, visible_terminal_text
from .terminal_credentials import PASSPHRASE_ENTRY, decode_terminal_credentials
from .generated_passphrase import PASSPHRASES, generated_passphrase_valid
from .session_output import SESSION_LISTS, valid_session_list
from lurker_lab.suites.storage.tcrypt_header import tcrypt_header_profile
from lurker_lab.suites.storage.veracrypt_device_confirmation import QUICK_FORMAT_PROMPT, verify_veracrypt_quick_format_loop


MAX_TRANSCRIPT = 1024**2
WITHHELD_LOG = b'Native command output is withheld for this private-file case.\n'


def output_options(withhold_output, diagnostics, output_profile=None):
    if type(withhold_output) is not bool:
        raise ValueError('terminal output policy must be Boolean')
    if output_profile is not None and (not withhold_output or output_profile not in (*PASSPHRASES, *SESSION_LISTS, 'tcrypt-header')):
        raise ValueError('private terminal observation requires withheld output and its fixed profile')
    if not withhold_output:
        if diagnostics not in (None, {}):
            raise ValueError('diagnostic matches require withheld native output')
        return {}
    diagnostics = {} if diagnostics is None else diagnostics
    if not isinstance(diagnostics, dict) or len(diagnostics) > 32:
        raise ValueError('private diagnostic declarations exceed their input bound')
    for name, literal in diagnostics.items():
        slug(name)
        if isinstance(literal, dict) and set(literal) == {'line'}:
            literal = literal['line']
        if (not isinstance(literal, str) or not 1 <= len(literal) <= 256
                or any(ord(character) < 32 or ord(character) > 126 for character in literal)):
            raise ValueError('private diagnostic patterns must be bounded printable ASCII literals')
    options = {'output_policy': 'withhold', 'diagnostics': copy.deepcopy(diagnostics)}
    if output_profile is not None:
        options['output_profile'] = output_profile
    return options


def redact(transcript, credentials):
    data = bytes(transcript)
    for secret in sorted({secret for secret in credentials if secret}, key=len, reverse=True):
        data = data.replace(secret, b"[REDACTED]")
        # Observation can close in the middle of an exposed credential.
        for length in range(len(secret) - 1, 0, -1):
            if data.endswith(secret[:length]):
                data = data[:-length] + b"[REDACTED]"
                break
    return data.decode("utf-8", errors="replace").encode("utf-8")


def serve(root, credentials):
    root = Path(root)
    intent = read_json(root / "intent.json")
    if intent.get('output_policy') not in (None, 'withhold'):
        raise ValueError('unknown native terminal output policy')
    options = output_options(intent.get('output_policy') == 'withhold', intent.get('diagnostics'), intent.get('output_profile'))
    guardian = {"pid": os.getpid(), "signature": birth_signature(os.getpid(), 'UTC'), "signature_tz": 'UTC'}
    atomic_json(root / "guardian.json", guardian)
    started, beginning = utc_now(), time.monotonic()
    remaining = (timestamp(intent["deadline"]) - started).total_seconds()
    if remaining <= 0:
        raise ValueError("terminal deadline passed before native dispatch")
    deadline = beginning + max(0, remaining)
    prompts = [value.encode("ascii") for value in intent["prompts"]]
    if len(credentials) != len(prompts):
        raise ValueError("terminal credentials differ from the declared prompt count")
    secrets = [secret for secret in credentials if secret]
    cancellation = intent.get('credential_mode') == PASSPHRASE_ENTRY and credentials == [None]
    quick_image = intent.get('owned_quick_format_image')
    confirmed = False
    if quick_image is not None:
        if not options or intent.get('storage_context') is not None or intent.get('credential_mode') is not None:
            raise ValueError('VeraCrypt quick format requires the private owned-device terminal')
        verify_veracrypt_quick_format_loop(intent['argv'], quick_image)
    matcher=authority=None;lease_required=False
    if intent.get('storage_context') is not None:
        if not options or intent.get('credential_mode') is not None:
            raise ValueError('native storage prompts require withheld output and ordinary credential input')
        context=intent['storage_context']
        if context.get('action')!='create' or context.get('create_profile', {}).get('backend') == 'veracrypt':
            authority=LinuxPromptAuthority(context,root,intent['deadline'])
        elif 'lease_tools' in context:authority=LinuxCreatePromptAuthority(context,root,intent['deadline'])
        lease_required='lease_tools' in context
        matcher=LinuxStoragePrompts(context,1,authority)
        if (intent['prompts']!=matcher.prompts or len(set(credentials))!=1 or len(credentials[0])>64
                or ('lease_tools' in context and intent['argv'][0]!='/usr/lib/lurker/bin/lurker')
                or intent['argv']!=storage_cli_command(context['host'],intent['argv'][0],context['action'],
                                                       context['image'],context['mountpoint'],
                                                       filesystem=context.get("filesystem"),
                                                       create_profile=context.get('create_profile'),
                                                       open_backend=context.get('open_backend'),
                                                       replace_existing='replace_source' in context)):
            raise ValueError('native storage prompt sequence or credential differs from the frozen policy')
    pid, master = pty.fork()
    if pid == 0:
        try:
            os.chdir(intent["cwd"])
            if options:
                os.umask(0o077)
            os.execve(intent["argv"][0], intent["argv"], intent["environment"])
        except BaseException:
            os.write(2, b"native terminal command could not execute\n")
            os._exit(127)
    child_identity = {"pid": pid, "signature": birth_signature(pid, 'UTC'), "signature_tz": 'UTC'}
    if matcher is not None:matcher.pid=pid
    atomic_json(root / "child.json", child_identity)
    transcript, consumed, supplied = bytearray(), 0, 0
    pending, hidden_since = None, None
    eof, child_status, failure = False, None, None

    def read_available(wait):
        nonlocal eof
        if eof or not select.select([master], [], [], wait)[0]:
            return b""
        try:
            chunk = os.read(master, 65536)
        except OSError as error:
            if error.errno != errno.EIO:
                raise
            chunk = b""
        if not chunk:
            eof = True
        return chunk

    def finish_child():
        """An unreaped direct child reserves its PID. A terminal holder might be unrelated."""
        nonlocal child_status
        for action, seconds in ((None, 0.25), (signal.SIGTERM, 1), (signal.SIGKILL, 1)):
            if child_status is None:
                child, status = os.waitpid(pid, os.WNOHANG)
                if child:
                    child_status = status
                elif action is not None:
                    try:
                        os.kill(pid, action)
                    except ProcessLookupError:
                        pass
                    except PermissionError:
                        return
            end = time.monotonic() + seconds
            while time.monotonic() < end:
                if child_status is None:
                    child, status = os.waitpid(pid, os.WNOHANG)
                    if child:
                        child_status = status
                if eof and child_status is not None:
                    return
                if eof:
                    time.sleep(0.01)
                else:
                    read_available(0.02)

    try:
        while True:
            now = time.monotonic()
            if now >= deadline:
                failure = "deadline"
                break
            chunk = read_available(min(0.01 if pending is not None else 0.05, deadline - now))
            if chunk:
                available = MAX_TRANSCRIPT - len(transcript)
                transcript.extend(chunk[:available])
                if len(chunk) > available:
                    failure = "transcript-limit"
                    break
                if any(secret in transcript for secret in secrets):
                    failure = "credential-exposed"
                    break
                # Paths in a listing can contain words such as sudo. No input is sent.
                if options.get('output_profile') in SESSION_LISTS and not prompts:
                    event = 'waiting'
                else:
                    event, consumed = terminal_prompt(transcript, consumed, prompts, supplied, pending, matcher)
                if event not in {'prompt','waiting'}:
                    failure = event
                    break
                visible = visible_terminal_text(transcript) if quick_image is not None else b''
                if quick_image is not None and visible[consumed:].rstrip(b' \t').splitlines()[-1:] == [QUICK_FORMAT_PROMPT]:
                    if confirmed or supplied or pending is not None or event != 'waiting':
                        failure = 'unexpected-veracrypt-quick-format-confirmation'
                        break
                    try:
                        verify_veracrypt_quick_format_loop(intent['argv'], quick_image)
                    except (OSError, ValueError):
                        failure = 'veracrypt-quick-format-loop-changed'
                        break
                    if time.monotonic() >= deadline:
                        failure = 'deadline'
                        break
                    os.write(master, b'y\n')
                    consumed = len(visible)
                    confirmed = True
                if event == 'prompt':
                    if quick_image is not None and not confirmed:
                        failure = 'veracrypt-quick-format-confirmation-missing'
                        break
                    pending, hidden_since = time.monotonic(), None
            child, status = os.waitpid(pid, os.WNOHANG)
            if child:
                child_status = status
                break
            if pending is not None:
                now = time.monotonic()
                flags = termios.tcgetattr(master)[3]
                event, hidden_since = terminal_echo(pending, hidden_since, now, flags)
                if event == 'ready':
                    if matcher is not None:
                        try:matcher.before_submit(supplied)
                        except NativeProbeTimeout:
                            failure='storage-prompt-proof-unavailable'
                            break
                        except (OSError,ValueError,TypeError):
                            failure='storage-prompt-source-mismatch'
                            break
                        if time.monotonic()>=deadline:
                            failure='deadline'
                            break
                        # The proof can take time. Inspect new terminal bytes
                        # before allowing input to the original hidden prompt.
                        extra=read_available(0)
                        if extra:
                            available=MAX_TRANSCRIPT-len(transcript);transcript.extend(extra[:available])
                            if len(extra)>available:failure='transcript-limit'
                            elif any(secret in transcript for secret in secrets):failure='credential-exposed'
                            else:
                                event,consumed=terminal_prompt(transcript,consumed,prompts,supplied,None,matcher)
                                if event!='waiting':failure=event if event!='prompt' else 'unexpected-credential-prompt'
                            if failure:break
                        child,status=os.waitpid(pid,os.WNOHANG)
                        if child:
                            child_status=status;failure='incomplete-prompt-sequence'
                            break
                    if cancellation:
                        if flags & (termios.ICANON | termios.ISIG):
                            failure = 'terminal-cancellation-mode-unavailable'
                            break
                        os.write(master, b'\x03')
                    else:
                        os.write(master, credentials[supplied] + b"\n")
                    if matcher is not None:matcher.submitted()
                    supplied += 1
                    pending, hidden_since = None, None
                elif event == 'terminal-echo-enabled':
                    failure = event
                    break
        # A no-input refusal can also exit just after the diagnostic.
        # Keep the protocol error and require both exit and terminal EOF.
        refusal = not prompts and failure == "authorization-prompt"
        drain_deadline = min(deadline, time.monotonic() + 0.25)
        while (child_status is not None or refusal) and not eof and time.monotonic() < drain_deadline:
            chunk = read_available(max(0, drain_deadline - time.monotonic()))
            if not chunk:
                break
            available = MAX_TRANSCRIPT - len(transcript)
            transcript.extend(chunk[:available])
            if len(chunk) > available:
                failure = failure or "transcript-limit"
                break
        if any(secret in transcript for secret in secrets):
            failure = "credential-exposed"
        while child_status is None:
            child, status = os.waitpid(pid, os.WNOHANG)
            if child:
                child_status = status
                break
            if not refusal or not eof or time.monotonic() >= drain_deadline:
                break
            time.sleep(min(0.01, max(0, drain_deadline - time.monotonic())))
        if (refusal and failure == 'authorization-prompt' and not credentials and not supplied
                and sys.platform.startswith('openbsd') and eof and child_status is not None
                and os.waitstatus_to_exitcode(child_status) == 1):
            from ..openbsd.openbsd_processes import refusal_with_terminal_warning
            if refusal_with_terminal_warning(intent['argv'], transcript, options.get('diagnostics')):
                failure = None
        attempts_complete = supplied == len(prompts) and (quick_image is None or confirmed)
        if matcher is not None and matcher.context.get("wrong_passphrase") and child_status is not None:
            attempts_complete = 1 <= supplied <= len(prompts)
        if not failure and not attempts_complete:
            failure = "incomplete-prompt-sequence"
        if failure and intent.get('managed') is True and child_status is None:
            finish_child()
        if (isinstance(authority, LinuxCreatePromptAuthority) and failure == 'incomplete-prompt-sequence'
                and child_status is not None and eof and os.waitstatus_to_exitcode(child_status) == 1):
            try:
                authority.finish_failed_format()
            except (OSError, ValueError, TypeError):
                pass  # Keep the protocol failure and the unconfirmed lease.
        if lease_required and child_status is not None and eof and not failure:
            try:authority.finish()
            except NativeProbeTimeout:failure='storage-lease-release-unavailable'
            except (OSError,ValueError,TypeError):failure='storage-lease-release-unconfirmed'
        resource_retained=lease_required and not authority.retirement_complete()
        if resource_retained and not failure:failure='storage-lease-release-unconfirmed'
        retained = child_status is None or not eof or bool(authority is not None and authority.active())
        if child_status is not None and not retained:
            os.close(master)
            master = None
        atomic_bytes(root / "terminal.log", WITHHELD_LOG if options else redact(transcript, credentials))
        result = {"schema": 1, "status": "timeout" if failure == "deadline" else "protocol-error" if failure else "completed",
                  "exit": os.waitstatus_to_exitcode(child_status) if child_status is not None else None,
                  "protocol_valid": failure is None, "protocol_error": failure, "prompts": supplied,
                  "started": utc_text(started), "ended": utc_text(utc_now()), "deadline": intent["deadline"],
                  "duration_ms": max(0, int((time.monotonic() - beginning) * 1000)), "guardian": guardian,
                  "process": child_identity, "retained": retained or resource_retained, "captured_native_bytes": len(transcript), "log": str(root / "terminal.log")}
        result['terminal_eof']=eof
        if authority is not None:result['loop_proof_processes']=authority.active()
        if lease_required:
            result['lease_retirement']={'required':True,'complete':not resource_retained,'observation':authority.retirement}
            if resource_retained:result['loop_proof_processes']+=authority.retirement_pending()
        if options:
            result.update(output_policy='withhold', diagnostics=terminal_diagnostics(transcript, options['diagnostics']))
            from .product_errors import error_terms, exited_during_prompts
            if (not failure and result['exit'] and eof) or exited_during_prompts(result):
                terms = error_terms(visible_terminal_text(transcript))
                if terms:
                    result['error_terms'] = terms
        if options.get('output_profile') in PASSPHRASES:
            result['generated_passphrase_valid'] = bool(not failure and child_status is not None and eof
                                                       and generated_passphrase_valid(transcript, options['output_profile']))
        if options.get('output_profile') in SESSION_LISTS:
            result['session_list_valid'] = (not failure and result['exit'] == 0 and eof
                                            and valid_session_list(visible_terminal_text(transcript), options['output_profile']))
        if options.get('output_profile') == 'tcrypt-header':
            checks = {}
            valid_read = not failure and result['exit'] == 0 and eof
            result['tcrypt_header'] = tcrypt_header_profile(transcript if valid_read else b'', checks=checks)
            result['tcrypt_checks'] = checks
        atomic_json(root / "result.json", result)
        # A closed observation is immutable. Keep draining without persisting late
        # bytes so the retained child can finish without a HUP or a full PTY buffer.
        while retained:
            if not eof:
                read_available(0.1)
            else:
                time.sleep(0.1)
            if child_status is None:
                child, status = os.waitpid(pid, os.WNOHANG)
                if child:child_status=status
            retained=child_status is None or not eof or bool(authority is not None and authority.active())
            if not retained:
                atomic_json(root / "eventual.json", {"schema": 1, "exit": os.waitstatus_to_exitcode(child_status),
                            "ended": utc_text(utc_now()), "process": child_identity})
    finally:
        if master is not None:
            # An internal observer error also retains the controlling terminal.
            # Closing a live child's master would deliver HUP and change its result.
            while child_status is None or not eof:
                try:
                    if child_status is None:
                        child, status = os.waitpid(pid, os.WNOHANG)
                        if child:child_status=status
                except ChildProcessError:
                    if eof:break
                try:
                    if eof:
                        time.sleep(0.1)
                    else:
                        read_available(0.1)
                except OSError:
                    time.sleep(0.1)
            if authority is not None:authority.wait()
            os.close(master)


def main():
    root = Path(sys.argv[1])
    packet = sys.stdin.buffer.read(8193)
    if len(packet) > 8192:
        raise ValueError("private terminal control exceeds its size limit")
    intent = read_json(root / 'intent.json')
    credentials = decode_terminal_credentials(load_json(packet), intent.get('credential_mode'), intent.get('output_policy') == 'withhold')
    serve(root, credentials)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
