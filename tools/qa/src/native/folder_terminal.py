"""Send credentials to the directory campaign CLI prompts."""

import errno
import os
import pty
import select
import time


def terminal(args, secrets=(), ok=True, timeout=150):
    pid, master = pty.fork()
    if pid == 0:
        os.execv(args[0], args)
    transcript = bytearray()
    pending = list(secrets)
    handled = 0
    finished = False
    deadline = time.monotonic() + timeout
    try:
        while time.monotonic() < deadline:
            if select.select([master], [], [], 0.1)[0]:
                try:
                    chunk = os.read(master, 65536)
                except OSError as error:
                    if error.errno != errno.EIO:
                        raise
                    chunk = b""
                transcript.extend(chunk)
                # Each prompt has its own marker; do not match an earlier prompt.
                for marker in (b"Passphrase:", b"Confirm passphrase:"):
                    index = transcript.find(marker, handled)
                    if index >= 0 and pending:
                        handled = index + len(marker)
                        os.write(master, pending.pop(0).encode() + b"\n")
                        break
            child, status = os.waitpid(pid, os.WNOHANG)
            if child:
                finished = True
                code = os.waitstatus_to_exitcode(status)
                diagnostic = transcript.decode(errors="replace")
                for secret in secrets:
                    diagnostic = diagnostic.replace(secret, "<redacted>")
                if (code == 0) != ok:
                    raise AssertionError(f"{args[1]} exit={code}: {diagnostic[-2000:]}")
                if pending:
                    raise AssertionError("Expected credential prompts did not execute")
                for secret in secrets:
                    if secret.encode() in transcript:
                        raise AssertionError("Secret echoed to terminal")
                return bytes(transcript)
        raise AssertionError(f"{args[1]} timed out")
    finally:
        if not finished:
            os.kill(pid, 9)
            os.waitpid(pid, 0)
        os.close(master)
