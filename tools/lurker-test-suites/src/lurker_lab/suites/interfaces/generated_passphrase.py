"""Observe the S08 output format without publishing generated secret bytes."""

import base64
import re
import string


PASSPHRASES = {
    "generated-passphrase": (),
    "generated-digits": ("--length=1", "--numbers"),
    "generated-mixed": ("--length", "16", "--uppercase", "--lowercase", "--numbers", "--special-characters", "--space"),
    "generated-length": ("--length", "4096"),
}


def generated_passphrase_valid(transcript, profile="generated-passphrase"):
    data = bytes(transcript)
    if profile == "generated-digits":
        return bool(re.fullmatch(rb"[0-9]\r?\n", data))
    if profile == "generated-length":
        return bool(re.fullmatch(rb"[A-Za-z0-9_-]{4096}\r?\n", data))
    if profile == "generated-mixed":
        if not re.fullmatch(rb"[ -~]{16}\r?\n", data):
            return False
        groups = (string.ascii_uppercase, string.ascii_lowercase, string.digits, string.punctuation, " ")
        return all(not set(data[:16]).isdisjoint(group.encode()) for group in groups)
    if profile != "generated-passphrase":
        return False
    if not re.fullmatch(rb"[A-Za-z0-9_-]{43}\r?\n", data):
        return False
    encoded = data.rstrip(b"\r\n")
    decoded = base64.urlsafe_b64decode(encoded + b"=")
    return len(decoded) == 32 and base64.urlsafe_b64encode(decoded).rstrip(b"=") == encoded
