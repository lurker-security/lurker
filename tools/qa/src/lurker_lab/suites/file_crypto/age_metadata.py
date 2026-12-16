"""Bounded age-v1 recipient observations without key or ciphertext contents."""

import base64
import binascii
import os
import stat


HEADER_LIMIT = 65536
# Format and hybrid stanza definitions, independent of the product's Rust decoder:
# https://raw.githubusercontent.com/FiloSottile/age/v1.4.0/internal/format/format.go
# https://raw.githubusercontent.com/FiloSottile/age/v1.4.0/pq.go
# Rust age also writes one ignorable stanza whose tag ends in "-grease".


def raw_base64(value):
    decoded = base64.b64decode(value + b"=" * (-len(value) % 4), validate=True)
    if base64.b64encode(decoded).rstrip(b"=") != value:
        raise ValueError("noncanonical age encoding")
    return decoded


def observe_header(stream):
    """Observe structure only. Authentication requires independent decryption."""
    remaining = HEADER_LIMIT

    def line():
        nonlocal remaining
        value = stream.readline(remaining + 1)
        remaining -= len(value)
        if remaining < 0 or not value.endswith(b"\n"):
            raise ValueError("incomplete or oversized age header")
        return value[:-1]

    def tokens(value):
        items = value.split(b" ")
        if not all(item and all(33 <= byte <= 126 for byte in item) for item in items):
            raise ValueError("invalid age header token")
        return items

    try:
        if line() != b"age-encryption.org/v1":
            raise ValueError("unexpected age intro")
        hybrid, grease, other, shapes = 0, 0, 0, True
        while True:
            items = tokens(line())
            if items[0] == b"---":
                if len(items) != 2 or len(raw_base64(items[1])) != 32 or not hybrid + grease + other:
                    raise ValueError("invalid age footer")
                break
            if items[0] != b"->" or not 2 <= len(items) <= 130 or hybrid + grease + other >= 32:
                raise ValueError("invalid age stanza")
            body = bytearray()
            while True:
                fragment = raw_base64(line())
                if len(fragment) > 48:
                    raise ValueError("oversized age body line")
                body.extend(fragment)
                if len(fragment) < 48:
                    break
            if items[1] == b"mlkem768x25519":
                hybrid += 1
                shapes = shapes and len(items) == 3 and len(raw_base64(items[2])) == 1120 and len(body) == 32
            elif items[1].endswith(b"-grease"):
                grease += 1
            else:
                other += 1
        return {"schema": 1, "valid": True, "hybrid_recipients": hybrid, "grease_stanzas": grease,
                "other_recipients": other, "hybrid_shapes": shapes}
    except (OSError, ValueError, binascii.Error):
        # Never echo an unexpected tag, argument, body or exception from candidate bytes.
        return {"schema": 1, "valid": False, "problem": "malformed-age-header"}


def recipient_profile(path):
    try:
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise ValueError("age output is not regular")
            return observe_header(stream)
    except (OSError, ValueError):
        return {"schema": 1, "valid": False, "problem": "age-output-unavailable"}
