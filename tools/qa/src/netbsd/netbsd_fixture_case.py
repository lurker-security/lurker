"""Use the NetBSD storage fixture from its assigned login-user case."""

import hashlib
import os
from pathlib import Path
import platform

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.desktop.desktop_storage_recipe import desktop_storage_recipe
from lurker_lab.common.mount_paths import open_mount_directory
from lurker_lab.suites.storage.mount_probe import NativeMountProbe, compile_mount_probe
from .netbsd_cgd_chain import CGD_DISKLABEL_MOUNTS
from .netbsd_cgd_metadata_recipe import OPERATION as CGD_METADATA
from .netbsd_guard import administrator_python
from .netbsd_storage_fixture import NETBSD_FIXTURE_BASE, NETBSD_FIXTURE_SCOPE, administrator_netbsd_fixture_source
from lurker_lab.suites.storage.storage_fixture_case import StorageFixture, StorageFixtureFailure
from lurker_lab.suites.storage.storage_recipe import storage_case_recipe


def cgd_temporary_parent(path):
    """Observe the shared snapshot parent. Do not open it or change it."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        return {"state": "absent"}
    except OSError as error:
        return {"state": "unavailable", "errno": error.errno}
    return {"state": "present", "uid": info.st_uid, "mode": info.st_mode}


class NetBSDStorageFixture(StorageFixture):
    def __init__(self, case, inputs, identity, environment, owner, *, after_reboot=False):
        identifier = case.recipe.get("id")
        filesystem = case.recipe["parameters"].get("filesystem_option") if identifier in {'V01', 'N06'} else None
        allow_reboot = identifier in {'V10', 'N06'}
        expected = (desktop_storage_recipe(identity.host_id) if identifier == 'S06'
                    else storage_case_recipe(identity.host_id, identifier, filesystem=filesystem))
        if (platform.system() != "NetBSD" or identity.system != "NetBSD" or identity.host_id != "netbsd"
                or identifier not in {"S03", "S04", "S06", "N01", "N03", "N06", "R01", "R04", "R06",
                                                 "V01", "V04", "V05", "V06", "V08", "V09", "V10"}
                or os.geteuid() == 0 or os.getuid() != os.geteuid() or identity.uid != os.getuid()
                or case.status != "PASS" or case.retained or json_bytes(case.recipe) != json_bytes(expected)
                or case.planned["key"] != expected["key"] or not isinstance(owner, dict)
                or owner.get("uid") != identity.uid or owner.get("host_id") != identity.host_id
                or owner.get("machine") != identity.machine
                or (owner.get("boot") != identity.boot and not allow_reboot)
                or (after_reboot and (not allow_reboot or owner.get("boot") == identity.boot))):
            raise ValueError("NetBSD fixture requires its original assigned login-user storage case")
        case.guard()
        self.case, self.inputs, self.identity = case, inputs, identity
        self.environment = dict(environment)
        self.owner = load_json(json_bytes(owner))
        self.transaction = hashlib.sha256((case.plan_sha256 + "/" + case.planned["key"]).encode()).hexdigest()[:32]
        self.python = administrator_python()
        self.filesystem = expected["parameters"].get("filesystem_option") or "ffs"
        self.configured_close = expected["id"] == "R04"
        self.allow_reboot = allow_reboot
        self.base, self.scope = NETBSD_FIXTURE_BASE, NETBSD_FIXTURE_SCOPE
        self.sequence, self.claim, self.state, self.uncertain = 0, None, None, False
        self.observed_mount = None
        if not after_reboot and identifier not in {"S06", "R06"}:
            case.add_evidence("cgd-temporary-parent", cgd_temporary_parent(Path("/tmp/lurker")))
        self.closed_metadata = expected["operation"] == CGD_METADATA
        if self.closed_metadata:
            return

        stage = "reboot-" if after_reboot else ""

        def query(argv):
            result = case.operation(stage + "compile-storage-mount-probe", argv, case.work, self.environment, timeout_seconds=120)
            if result["status"] != "completed" or case.retained:
                raise StorageFixtureFailure(result)
            with Path(result["log"]).open("rb") as stream:
                output = stream.read(65537)
            if len(output) > 65536:
                raise ValueError("NetBSD compiler output exceeds the fixture observation bound")
            return {"exit": result["exit"], "stderr": output}

        self.compiled_probe = compile_mount_probe(case.work / (stage + "storage-mount-probe"), inputs.tools["cc"], query)
        self.probe = NativeMountProbe(self.compiled_probe)
        case.add_evidence(stage + "compiled-storage-mount-probe", self.compiled_probe)

    def source_program(self):
        return administrator_netbsd_fixture_source(configured_close=self.configured_close, ffs1=self.filesystem == "ufs1",
                                                   allow_reboot=self.allow_reboot)

    def request_extra(self, action):
        if self.closed_metadata and action not in {"prepare", "inspect", "bind-source", "verify-closed", "retire"}:
            raise ValueError("NetBSD CGD metadata only permits a closed fixture")
        request = {'filesystem': self.filesystem} if self.filesystem in {'ufs1', *CGD_DISKLABEL_MOUNTS} else {}
        if not action.startswith("observe-open-"):
            return request
        if self.claim is None or self.state is None or self.state["status"] != "closed":
            raise ValueError("NetBSD mounted observation requires its original closed fixture")
        try:
            descriptor = open_mount_directory(self.claim["mountpoint"])
            try:
                self.observed_mount = self.probe.identity(self.claim["mountpoint"], descriptor)
            finally:
                os.close(descriptor)
        except BaseException:
            self.uncertain = True
            raise
        return request | {"expected_mount": self.observed_mount}

    def validate_response(self, action, value):
        state = value["state"]
        required = {"schema", "status", "next_phase", "sequence", "pending_action", "ffs_id", "current_chain"}
        optional = {'release'}
        if self.filesystem in CGD_DISKLABEL_MOUNTS:
            optional.add(self.filesystem + '_id')
        if self.allow_reboot:
            required.add('boot')
            optional.update({'reboot_from', 'reboot_after'})
            if self.filesystem == 'zfs':
                optional.add('shutdown_export')
        if (value["claim"].get("filesystem", "ffs") != self.filesystem
                or value["claim"].get("configured_close", False) is not self.configured_close
                or value["claim"].get("reboot", False) is not self.allow_reboot
                or not required <= set(state) <= required | optional or type(state["schema"]) is not int or state["schema"] != 1
                or type(state["sequence"]) is not int or not 1 <= state["sequence"] < 1000000
                or action != "inspect" and state["pending_action"] is not None):
            raise ValueError("NetBSD response lacks its original fixture observation")
        if action != "inspect" and state["sequence"] != (1 if self.state is None else self.state["sequence"] + 1):
            raise ValueError("NetBSD response changed its original fixture sequence")
        if action.startswith("observe-open-"):
            chain = state["current_chain"]
            if not isinstance(chain, dict) or json_bytes(chain.get("mount")) != json_bytes(self.observed_mount):
                raise ValueError("NetBSD mounted response differs from the held caller descriptor")
            if self.filesystem in CGD_DISKLABEL_MOUNTS:
                facts = chain[self.filesystem]
                original = facts if self.filesystem == 'hammer2' else facts['filesystem_id']
                if state.get(self.filesystem + '_id') != original:
                    raise ValueError('NetBSD mounted response differs from the original disklabel filesystem identity')
