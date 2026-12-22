"""Release one verified FreeBSD test fixture and restore its installation."""

import hashlib
import inspect
from pathlib import Path
import re

from lurker_lab.common.assets import asset_path
from lurker_lab.common.records import atomic_json
from ..bundles import load_json
from ..classification import case_path
from ..collection import collection_lock
from ..packages.pkg_mutation import ROOT_MUTATE
from ..packages.retained_host import RetainedHost, run
from ..schema import digest
from ..storage.storage_recovery import open_grant, release_open_grant
from .freebsd_guardian_file import close_proven, guardian_case_key
from .freebsd_guardian_file_admin import CLI, GUARDIAN, OBSERVER, guardian_file_program
from .freebsd_state import GELI_ZFS_KEY, observe, parse_geom, parse_mounts, storage_restored


def retired_zfs(target, case, evidence, transaction, install):
    """Verify the original release. Never repeat a file operation."""
    if case["key"] != GELI_ZFS_KEY or case["status"] != "FAIL" or case["cleanup"] != "retained":
        raise ValueError("Recovery requires a retained GELI ZFS file case.")
    steps = case["steps"]
    probe = evidence("B06", "package-probe-observation")
    command = evidence("V01", "cleanup-storage-fixture-10-retire-command")
    retired = evidence("V01", "storage-fixture-10-retire-observation")
    claim, state = retired["claim"], retired["state"]
    python = command["argv"][2]
    operation = str(target.job / case_path(case["key"]).removesuffix(".json"))
    resources = evidence("V01", "retained-resources")["resources"]
    before, after = evidence("V01", "storage-before"), evidence("V01", "storage-after")
    if ([s["id"] for s in steps[-4:]] != ["close-verify-native-resources-released", "source-identity-stable",
                                           "installed-source-unchanged", "native-inventory-restored"]
            or any(s["status"] != "PASS" for s in steps[:-1]) or steps[-1]["status"] != "FAIL"
            or probe["transaction"] != install or probe["action"] != "probe" or probe["candidate_processes"] != []
            or not re.fullmatch(r"/usr/local/bin/python3\.[0-9]+", python)
            or command["status"] != "completed" or command["exit"] != 0 or command["retained"] is not False
            or claim["scope"] != "installed-freebsd-storage-fixture" or claim["filesystem"] != "zfs"
            or claim["lock"] != target.owner or claim["transaction"] != transaction
            or state["status"] != "retired" or state["sequence"] != 10 or state["next_phase"] != 3
            or state["pending_action"] is not None or state["current_chain"] is not None
            or state["release"] != dict(kernel_mds=0, native_fstat_probes=1, observed_md_units=0, process_references=0)
            or resources != [dict(kind="installed-storage-fixture", reason="protocol",
                                  operation=operation, transaction=transaction)]
            or storage_restored(before, after) or not storage_restored(before, after, zfs=True)):
        raise ValueError("The original GELI ZFS file release is incomplete.")
    return python, install, dict(retired=retired, transaction=transaction), after


def recovery_inputs(target):
    bundle = target.bundle
    retained = bundle.json("host.json")["retained"]
    rows = [r for r in target.plan["plan"] if r["host"] == "freebsd" and
            (r["id"] in {"B05", "B06"} or Path(case_path(r["key"])).stem in retained)]
    ids = sorted(r["id"] for r in rows)
    if len(ids) != 3 or ids[:2] != ["B05", "B06"]:
        raise ValueError("Recovery requires one retained FreeBSD fixture.")
    selected = ids[-1]
    cases = {r["id"]: bundle.json(case_path(r["key"])) for r in rows}
    prefix = {r["id"]: Path(case_path(r["key"])).stem for r in rows}

    def evidence(code, name):
        return bundle.json(f"evidence/{prefix[code]}-{name}.json")

    def transaction(code):
        return hashlib.sha256((target.sha + "/" + cases[code]["key"]).encode()).hexdigest()[:32]

    install = transaction("B05")
    package = evidence("B05", "package-inventory")
    initial = evidence("B05", "initial-installation")
    prepared = evidence("B05", "package-prepare-observation")
    installed = evidence("B05", "package-install-observation")
    if (set(retained) != {prefix[selected], prefix["B06"], "package-" + install, "native-process-ownership"}
            or cases["B05"]["status"] != "PASS" or cases["B06"]["status"] != "FAIL"
            or [s["id"] for s in cases["B06"]["steps"]] != ["all-live-resources-closed"]
            or initial != {"exit": 1, "output": "", "conflicts": []}
            or prepared["transaction"] != install or installed["transaction"] != install
            or prepared["sha256"] != digest(package["sha256"]) or cases["B05"]["artifact_sha256"] != package["sha256"]
            or installed["action"] != "install" or installed["exit"] != 0):
        raise ValueError("The retained FreeBSD installation records differ.")
    row, = (r for r in rows if r["id"] == selected)
    work = target.job / "cases" / prefix[selected]
    if grant := open_grant(target, row, cases[selected], work, evidence):
        python = evidence("B05", "package-prepare-command")["argv"][2]
        if not re.fullmatch(r"/usr/local/bin/python3\.[0-9]+", python):
            raise ValueError("The original FreeBSD administrator interpreter changed.")
        return python, install, dict(storage=grant, transaction=transaction(selected)), grant["before"]
    if selected == "V01":
        return retired_zfs(target, cases[selected], evidence, transaction(selected), install)
    if selected in {"R02", "V02", "V09"}:
        from .freebsd_preferences_recovery import preferences_inputs
        return preferences_inputs(target, cases[selected], evidence, install)
    if selected != "F02":
        raise ValueError("The retained FreeBSD case has no verified release procedure.")
    fixture = transaction("F02")
    result = evidence("F02", "guardian-file-native-result")
    facts = result["facts"]
    backend, filesystem = facts["backend"], facts["filesystem"]
    cli = digest(package["files"][CLI.lstrip("/")]["sha256"])
    guardian = digest(package["files"][GUARDIAN.lstrip("/")]["sha256"])
    python = evidence("F02", "guardian-run-command")["argv"][3]
    resources = evidence("F02", "retained-resources")["resources"]
    if (not re.fullmatch(r"/usr/local/bin/python3\.[0-9]+", python)
            or cases["F02"]["key"] != guardian_case_key(backend, filesystem, "file")
            or cases["F02"]["status"] != "FAIL" or result["status"] != "observed"
            or result["resources_restored"] is not False or facts["mount_remaining"] is not True
            or resources != [dict(kind="freebsd-guardian-fixture", transaction=fixture, reason="protocol")]
            or facts["source_kind"] != "file-container" or facts["binary_sha256"] != cli
            or facts["commit"] != package["product_commit"] or facts["write_sha256"] != facts["input_sha256"]
            or [(c["action"], c["exit_code"], c["timed_out"]) for c in facts["commands"]] != [
                ("create", 0, False), ("mount", 0, False), ("unmount", 1, False), ("unmount", 1, False)]):
        raise ValueError("The retained operation is not an interrupted F02 file close.")
    claim = dict(owner=target.owner, transaction=fixture, backend=backend, filesystem=filesystem,
                 cli_sha256=cli, guardian_sha256=guardian, product_commit=facts["commit"])
    return python, install, claim, evidence("F02", "guardian-storage-before")


def reconcile(request):
    """Run in the guarded administrator interpreter. Use only the installed normal close."""
    action = request.pop("action")
    guard_owner(request["owner"])
    if not re.fullmatch("[0-9a-f]{32}", request["transaction"]):
        raise ValueError("Invalid test transaction.")
    directory = root_path(Path(FIXTURE_ROOT) / request["transaction"], directory=True)
    claim = load_json(root_path(directory / "claim.json", single=True).read_bytes())
    if ("assignments" in claim or any(claim.get(k) != v for k, v in request.items())
            or hash_file(root_path(CLI, single=True)) != claim["cli_sha256"]
            or hash_file(root_path(Path(GUARDIAN).resolve(strict=True), single=True)) != claim["guardian_sha256"]):
        raise ValueError("The original guardian file or program changed.")
    original = claim | {"action": "retire"}
    guardian_file_request(original)
    if action == "retire":
        return administer_guardian_file(original)
    if action != "close":
        raise ValueError("Unknown recovery action.")
    release = directory / "released.json"
    if release.exists():
        return load_json(root_path(release, single=True).read_bytes())["proof"]
    uid = claim["owner"]["uid"]
    target = directory / "scratch/mount"
    work = directory / "scratch/work"
    if work.resolve(strict=True) != work or target.resolve(strict=True) != target:
        raise ValueError("The guardian workspace changed.")
    names = os.listdir(work)
    if len(names) != 1 or not re.fullmatch("lurker-fs-cli-[a-z0-9_]{8}", names[0]):
        raise ValueError("The original private working directory is ambiguous.")
    source = work / names[0] / "vault.img"
    info = source.lstat()
    if (source.resolve(strict=True) != source or info.st_uid != uid or info.st_nlink != 1
            or info.st_mode != stat.S_IFREG | 0o600 or not os.path.ismount(target)):
        raise ValueError("The test source or mount changed.")
    proof = observer["close_volume"](source, target, claim["backend"], claim["filesystem"], uid)
    if not guardian_refs_absent(directory, target, source):
        raise ValueError("The guardian has active references.")
    guard_owner(claim["owner"])
    save_record(release, {"source": str(source), "proof": proof})
    return proof


def recovery_program():
    observer = asset_path("_assets/" + OBSERVER).read_text(encoding="utf-8")
    return (guardian_file_program() + "\nobserver = {'__name__': 'guardian'}\n"
            + f"exec({observer!r}, observer)\n" + inspect.getsource(reconcile)
            + "\nprint(json.dumps(reconcile(load_json(packet))))\n")


def recover_freebsd(root, site):
    with collection_lock(root / "launch"):
        target = RetainedHost(root, site, "freebsd")
        python, install, claim, before = recovery_inputs(target)
        with target.restore(install) as pending:
            if pending:
                marker = target.output / "guardian-retired.json"
                if "storage" in claim:
                    release_open_grant(target, claim["storage"])
                elif "retired" in claim:
                    from .freebsd_storage_fixture import administrator_freebsd_fixture_source
                    program = administrator_freebsd_fixture_source(filesystem="zfs")
                    request = dict(schema=1, lock=target.owner, transaction=claim["transaction"], action="inspect")
                    if run(target, python, program, request, admin=True) != claim["retired"]:
                        raise ValueError("The original GELI ZFS retirement record changed.")
                elif "terminal" in claim:
                    from .freebsd_preferences_recovery import release_backing
                    release_backing(target, python, claim)
                elif not marker.exists():
                    def guardian(action):
                        return run(target, python, recovery_program(), claim | dict(action=action), admin=True)

                    proof = guardian("close")
                    if not close_proven(proof, claim, target.owner["uid"]):
                        raise ValueError("Guardian close proof is incomplete.")
                    atomic_json(target.output / "guardian-close.json", proof)
                    if guardian("retire") != {"status": "removed", "removed": True}:
                        raise ValueError("The guardian file is still present.")
                    atomic_json(marker, claim)
                elif load_json(marker.read_bytes()) != claim:
                    raise ValueError("The original retirement record changed.")
                program = ("import hashlib,json,platform,re,subprocess,sys,xml.etree.ElementTree as ET\nfrom pathlib import Path\n"
                           + "\n".join(map(inspect.getsource, (parse_mounts, parse_geom, observe)))
                           + "\nprint(json.dumps(observe(json.load(sys.stdin)['sudo'])))")
                after = run(target, python, program, {"sudo": target.identity.sudo})
                if not storage_restored(before, after) or "retired" in claim and after != before:
                    raise ValueError("The FreeBSD storage inventory differs after close.")
                packet = dict(schema=1, transaction=install, lock=target.owner, action="restore")
                result = run(target, python, ROOT_MUTATE, packet, admin=True, timeout=600)
                if (result.get("initial_restored") is not True or result.get("transaction") != install
                        or result.get("action") != "restore" or result.get("exit") != 0):
                    raise ValueError("The FreeBSD installation is unresolved.")
                atomic_json(target.output / "restoration.json", dict(restored=True, retired=claim["transaction"]))
        return target.result
