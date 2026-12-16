"""Strict field and identity checks shared by native packages and evidence."""

from datetime import datetime, timezone
from pathlib import PurePosixPath
import re


def fields(value, names):
    if not isinstance(value, dict) or set(value) != set(names.split()):
        raise ValueError("record fields differ from the version-one contract")
    return value


def text(value):
    if not isinstance(value, str) or not value or "\x00" in value:
        raise ValueError("require a nonempty string without NUL")
    value.encode("utf-8", errors="strict")
    return value


def integer(value, minimum=0):
    if type(value) is not int or value < minimum:
        raise ValueError("require an integer within the specified range")
    return value


def digest(value, git=False):
    widths = (40, 64) if git else (64,)
    if not isinstance(value, str) or len(value) not in widths or not re.fullmatch(r"[0-9a-f]+", value):
        raise ValueError("invalid lowercase digest")
    return value


def timestamp(value):
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?Z", value):
        raise ValueError("require an RFC 3339 UTC timestamp ending in Z")
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise ValueError("invalid UTC date or time") from error


def seconds_left(deadline):
    if deadline is None:
        return None
    remaining = (timestamp(deadline) - datetime.now(timezone.utc)).total_seconds()
    if remaining <= 0:
        raise TimeoutError("operation deadline expired")
    return remaining


def slug(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", value):
        raise ValueError("invalid lower-case ASCII dimension")
    return value


def sequence(value, validate, unique=False):
    if not isinstance(value, list):
        raise ValueError("require an array")
    for item in value:
        validate(item)
    if unique and len(value) != len(set(value)):
        raise ValueError("duplicate array member")
    return value


def evidence_path(value):
    text(value)
    path = PurePosixPath(value)
    if path.is_absolute() or "\\" in value or any(part in ("", ".", "..") for part in value.split("/")):
        raise ValueError("unsafe evidence path")
    return value
