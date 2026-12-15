"""Read installed package state without deploying a persistent native worker."""

from dataclasses import asdict, replace
import hashlib
import json
import os
from pathlib import Path
import subprocess

from lurker_lab.common.records import read_json, sha256_file
from .packages import package_adapter, satisfies
from .profiles import select_tools
from .providers import alternatives


def inventory(profile, sudo):
    manager = profile["manager"]
    if manager == "pacman":
        from .arch_packages import inventory as arch_inventory
        rows = arch_inventory()
    elif manager == "brew":
        from .brew_packages import BREW, query
        rows = {}
        for line in query([BREW, "list", "--formula", "--versions"]).splitlines():
            fields = line.split()
            if fields and fields[0] in profile["packages"]:
                if fields[0] in rows or len(fields) != 2:
                    raise ValueError("ambiguous installed Homebrew kegs: " + fields[0])
                rows[fields[0]] = fields[1]
    else:
        adapter = package_adapter(manager, sudo, profile.get("package_pins", {}))
        return {name: adapter.installed(name) for name in profile["packages"]}, None
    return {name: rows.get(name) for name in profile["packages"]}, rows


def inspect_native(host, identity, profile, bootstrap, scratch):
    from .probes import capability, tool_environment
    from .resources import measure
    from .profiles import check_setup_release

    os.environ.update(GOTOOLCHAIN="local", RUSTUP_AUTO_INSTALL="0", HOMEBREW_NO_AUTO_UPDATE="1",
                      GIT_OPTIONAL_LOCKS="0", PYTHONDONTWRITEBYTECODE="1", UV_OFFLINE="1")
    selected = select_tools(profile, host.tools)
    if bootstrap:
        selected.update({name: bootstrap[name] for name in ("python", "git") if bootstrap[name]})
    native = replace(host, tools=selected)
    os.environ["PATH"] = tool_environment(native, profile)["PATH"]
    installed, cohort = inventory(profile, identity.sudo)
    providers = alternatives(profile | {"probe_host": native}, installed) if bootstrap else {}
    proposals = []
    for name, version in installed.items():
        if name not in providers and not satisfies(profile, name, version):
            proposals.append({"package": name, "action": "install" if version is None else "reconcile-version",
                              "before": version, "requested_pin": profile.get("package_pins", {}).get(name),
                              "minimum": profile.get("package_minimums", {}).get(name)})
    roots = host.resolved_roots(identity.home)
    receipt_path = Path(roots["result_root"]) / "latest-setup.json"
    previous = accepted = None
    if receipt_path.is_file() and not receipt_path.is_symlink():
        receipt = read_json(receipt_path)
        accepted = {"path": str(receipt_path), "sha256": sha256_file(receipt_path), "operation": receipt["operation"],
                    "status": receipt["status"], "matching_identity": receipt["identity"] == identity.record(),
                    "matching_profile": receipt["profile_sha256"] == profile["sha256"]}
        if receipt["identity"]["machine"] == identity.machine:
            previous = receipt
    checks = []
    result = {"schema": 1, "installed": installed, "proposed": proposals, "providers": providers,
              "accepted_receipt": accepted, "scope": ["native-packages", "accepted-receipt"], "capabilities": checks}
    if not bootstrap:
        return result
    result["scope"].append("environment")
    lock = {"manager": profile["manager"], "packages": {k: v for k, v in installed.items() if k not in providers}}
    if profile["manager"] == "pacman":
        lock["cohort"] = {"accepted": cohort}
    try:
        check_setup_release(profile, identity)
        _, resources = measure(roots, identity.system, host.build_jobs, 2 * 1024**3)
        checks.extend(resources)
        if host.id == "gentoo":
            from .portage_use import CONTENT
            path = Path("/etc/portage/package.use/zz-lurker-lab")
            configured = not path.is_symlink() and path.is_file() and path.read_bytes() == CONTENT
            checks.append(capability("setting.gentoo.use-flags", {"configured": True}, {"configured": configured},
                                     configured, "Check the scoped Gentoo USE settings."))
        from .worker import evaluate
        request = {"action": "doctor", "host": asdict(host), "python": bootstrap["python"], "git": bootstrap["git"]}
        evaluate(native, identity, profile, request, scratch, lock, previous, [], checks, lock=None, lock_owner=None)
    except (OSError, RuntimeError, ValueError, KeyError, subprocess.SubprocessError) as error:
        checks.append(capability("environment.incomplete", {"complete": True}, {}, False, str(error)))
    return result


REMOTE = r'''
import hashlib,json,pathlib,sys,tempfile
archive=sys.stdin.buffer.read(32*1024**2+1)
if len(archive)>32*1024**2 or hashlib.sha256(archive).hexdigest()!=sys.argv[1]:
 raise ValueError('inspection tool digest mismatch')
request=json.loads(sys.argv[2])
with tempfile.TemporaryDirectory(prefix='lurker-inspect-') as temporary:
 path=pathlib.Path(temporary)/'tools.zip';path.write_bytes(archive);sys.path.insert(0,str(path))
 import subprocess
 from lurker_lab.common.inventory import Host
 from lurker_lab.common.transport.ssh import IDENTITY_PROBE,parse_identity
 from lurker_lab.environment.inspection import inspect_native
 host=Host(**request['host'])
 identity=parse_identity(host,subprocess.check_output(['/bin/sh','-c',IDENTITY_PROBE]))
 if identity.record()!=request['identity']:raise ValueError('host identity changed during inspection')
 result=inspect_native(host,identity,request['profile'],request['bootstrap'],path.parent)
 result['tools_sha256']=sys.argv[1]
print(json.dumps(result,sort_keys=True))
'''


def packages(transport, interpreter, host, identity, profile, archive, *, bootstrap=None):
    request = {"host": asdict(host), "identity": identity.record(), "profile": profile, "bootstrap": bootstrap}
    digest = hashlib.sha256(archive).hexdigest()
    result = transport.run([interpreter, "-I", "-S", "-c", REMOTE, digest, json.dumps(request)],
                           data=archive, timeout=900)
    record = json.loads(result.stdout)
    if record.get("schema") != 1 or record.get("tools_sha256") != digest:
        raise ValueError("native inspection response differs from its tool snapshot")
    if set(record["installed"]) != set(profile["packages"]):
        raise ValueError("native inspection has an incomplete package inventory")
    return record
