"""Read the protected OpenBSD link inputs for the assigned release, if available."""

from hashlib import sha256

from lurker_lab.common.packages import release_path
from lurker_lab.common.records import bounded_regular_file, load_json
from lurker_lab.common.recipes.openbsd_inputs import boot_relinked_path
from lurker_lab.suites.schema import digest


def release_inputs(build_root, origin, package):
    """Use the original package receipt. Older releases need exact runtime hashes."""
    host = release_path(build_root, origin) / "hosts/openbsd"
    name = "logs/b05-openbsd-relink-inputs.txt"
    try:
        record = load_json(bounded_regular_file(host / "collected.json", 8 * 1024**2))
        if (record["operation"] != origin or record["host"] != "openbsd" or record["status"] != "PASS"
                or record["package"] != package or record["identity"]["system"] != "OpenBSD"):
            return None
        entry, = [f for stage in record["stages"] if stage["stage"] == "B05" and stage["status"] == "PASS"
                  for f in stage["logs"] if f["path"] == name]
        path = host / name
        if any(p.is_symlink() for p in (path.parent, host, host.parent)):
            return None
        raw = bounded_regular_file(path, 16384)
        if len(raw) != entry["bytes"] or sha256(raw).hexdigest() != entry["sha256"]:
            return None
        archives = load_json(raw)
        if not archives or not isinstance(archives, dict):
            return None
        for library, proof in archives.items():
            if (not boot_relinked_path(library) or set(proof) != {"path", "sha256"}
                    or proof["path"] != "/usr/share/relink" + library + ".a"):
                return None
            digest(proof["sha256"])
        return {"machine": record["identity"]["machine"], "release": record["identity"]["release"],
                "archives": archives}
    except (OSError, KeyError, TypeError, ValueError):
        return None
