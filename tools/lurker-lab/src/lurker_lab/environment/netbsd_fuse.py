"""Prepare the separately installed, managed NetBSD FUSE host libraries."""

from pathlib import Path

from lurker_lab.common.records import atomic_json, read_json
from .build_inputs import compatible_retained_inputs
from lurker_lab.common.checks import netbsd_fuse_probe
from . import netbsd_fuse_build, netbsd_library_install
from .probes import capability


ROLE = "netbsd-fuse"


def prepare(host, identity, roots, source, source_record, context, environment, lock, journal, *, apply, expected=None):
    if identity.system != "NetBSD":
        raise ValueError("the managed NetBSD FUSE prerequisite requires NetBSD")
    key, inputs = netbsd_fuse_build.recipe_inputs(source, context) if apply else (
        (expected.get("fingerprint"), expected.get("inputs")) if expected else (None, None))
    installed = netbsd_library_install.observe()
    origin = read_json(Path(installed["manifest"]).parent / "lab-inputs.json") if installed else None
    accepted = bool(origin) and key is not None and (origin["fingerprint"] == key or (
        apply and compatible_retained_inputs(origin["inputs"], inputs)))
    changes = []
    if not accepted and apply:
        output, proof = netbsd_fuse_build.build(host, identity, roots, source, source_record, context, environment, lock, journal)
        step = netbsd_library_install.execute(identity, lock, journal, output=output)
        if step["observed"]["changed"]:
            changes.append(step)
        installed = netbsd_library_install.observe()
        if installed is None:
            raise ValueError("NetBSD library installation completed without its protected receipt")
        origin = read_json(Path(installed["manifest"]).parent / "lab-inputs.json")
        if origin != proof:
            raise ValueError("installed NetBSD library origin differs from the verified build")
        accepted = True
    record = {"schema": 1, "role": ROLE, "fingerprint": origin["fingerprint"] if accepted else key,
              "inputs": origin["inputs"] if accepted else inputs, "requested_fingerprint": key,
              "origin": origin, "installed": installed}
    functional = netbsd_fuse_probe.probe(host, environment, journal)
    result = capability("host.netbsd-fuse", {"managed_provenance": True, "native_mappings_verified": True},
                        {"installation": installed, "functional": functional["observed"]},
                        accepted and functional["status"] == "ready",
                        "Apply setup to build and install the approved native NetBSD FUSE libraries.")
    atomic_json(Path(journal) / "netbsd-fuse-managed.json", {"schema": 1, "capability": result, "prerequisite": record})
    return changes, result, record
