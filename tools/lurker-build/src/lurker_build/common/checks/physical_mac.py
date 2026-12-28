"""Require native hardware evidence on the same machine selected for QA."""

import re

from lurker_build.common.transport.ssh import IDENTITY_PROBE, parse_identity, probe_fields


PROBE = r"""
printf 'model\t%s\n' "$(/usr/sbin/sysctl -n hw.model 2>/dev/null)"
printf 'hypervisor\t%s\n' "$(/usr/sbin/sysctl -n kern.hv_vmm_present 2>/dev/null)"
""" + IDENTITY_PROBE


def hardware_problem(transport, host, expected):
    if host.id != "macos":
        return None
    raw = transport.run(["/bin/sh", "-c", PROBE]).stdout
    try:
        if parse_identity(host, raw) != expected:
            return "Mac machine identity changed during hardware verification"
        values = probe_fields(host, raw)
    except ValueError:
        return "Mac machine identity could not be verified"
    model = values.get("model", "")
    if values.get("hypervisor") != "0" or not re.fullmatch(
            r"(?:Mac|Macmini|MacBookAir|MacBookPro|MacPro|iMac)[0-9]+,[0-9]+", model):
        return "Physical Mac required. Virtual or unverified Mac hardware."
    return None
