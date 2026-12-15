"""Observe the S08 output format without publishing generated secret bytes."""

import base64
import re


def generated_passphrase_valid(transcript):
    data = bytes(transcript)
    if not re.fullmatch(rb"[A-Za-z0-9_-]{43}\r?\n", data):
        return False
    encoded = data.rstrip(b"\r\n")
    decoded = base64.urlsafe_b64decode(encoded + b"=")
    return len(decoded) == 32 and base64.urlsafe_b64encode(decoded).rstrip(b"=") == encoded
