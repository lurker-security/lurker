"""Fixed comparison rules; observations cannot select their own expectations."""

import json
import math

from lurker_build.common.validation import digest, fields, integer


def canonical(value):
    """Preserve JSON types, including the distinction between true and one."""
    if value is None or type(value) in (str, bool, int):
        pass
    elif type(value) is float:
        if not math.isfinite(value):
            raise ValueError("nonfinite observation")
    elif type(value) is list:
        for item in value:
            canonical(item)
    elif type(value) is dict and all(type(key) is str for key in value):
        for item in value.values():
            canonical(item)
    else:
        raise ValueError("observation is not a JSON value")
    try:
        return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    except (UnicodeError, ValueError) as error:
        raise ValueError("invalid UTF-8 JSON observation") from error


def byte_array(value):
    if type(value) is not list:
        raise ValueError("byte comparison requires arrays of octets")
    for item in value:
        if integer(item) > 255:
            raise ValueError("byte exceeds 255")
    return bytes(value)


def members(value):
    if type(value) is not list:
        raise ValueError("set comparison requires arrays")
    result = {canonical(item) for item in value}
    if len(result) != len(value):
        raise ValueError("duplicate member in a set observation")
    return result


def signed_integer(value):
    if type(value) is not int:
        raise ValueError("integer-range requires integer bounds and observations")
    return value


def validate_expected(rule, expected):
    canonical(expected)
    if rule == "exact":
        return
    if rule == "bytes":
        byte_array(expected)
    elif rule == "digest":
        digest(expected)
    elif rule == "set":
        members(expected)
    elif rule == "integer-range":
        fields(expected, "min max")
        if signed_integer(expected["min"]) > signed_integer(expected["max"]):
            raise ValueError("reversed assertion bounds")
    elif rule == "absence":
        if expected is not None:
            raise ValueError("absence requires a null expectation")
    else:
        raise ValueError("unknown assertion comparison")


def compare(rule, expected, observed):
    validate_expected(rule, expected)
    canonical(observed)
    if rule == "exact":
        return canonical(expected) == canonical(observed)
    if rule == "bytes":
        return byte_array(expected) == byte_array(observed)
    if rule == "digest":
        return digest(expected) == digest(observed)
    if rule == "set":
        return members(expected) == members(observed)
    if rule == "integer-range":
        return expected["min"] <= signed_integer(observed) <= expected["max"]
    return observed is None


def evaluate(assertion, step):
    """The frozen recipe supplies the rule and expected value, never the receipt."""
    fields(assertion, "id comparison expected")
    if step["id"] != assertion["id"] or canonical(step["expected"]) != canonical(assertion["expected"]):
        raise ValueError("recorded assertion differs from the frozen recipe")
    result = "PASS" if compare(assertion["comparison"], assertion["expected"], step["observed"]) else "FAIL"
    if step["status"] != result:
        raise ValueError("claimed assertion status contradicts the observation")
    return result
