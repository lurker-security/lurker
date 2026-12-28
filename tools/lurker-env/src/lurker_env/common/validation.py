"""Limit Git commands to the remaining operation time."""

import re
from datetime import datetime, timezone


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
