from dataclasses import asdict
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.build import coordinator
from lurker_lab.common.inventory import HOST_IDS, load_site
from lurker_lab.common.records import atomic_json
from lurker_lab.common.ssh import NATIVE_IDENTITIES, RemoteError


class CoordinatorTests(unittest.TestCase):
    def test_eleven_hosts_duplicate_retry_and_recovery(self):
        site = load_site(Path(__file__).resolve().parents[2] / "examples/site.toml")
        plan = dict(operation="operation", deadline="2099-01-01T00:00:00Z",
                    hosts={key: asdict(host) for key, host in site.hosts.items()})
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        contacted = []
        started = []

        def probe(host):
            name = host.id
            contacted.append(name)
            if name == "freebsd" and contacted.count(name) == 1:
                raise RemoteError("offline")
            machine = "duplicate" if name in ("ubuntu", "gentoo") else name
            system, arch, distro = NATIVE_IDENTITIES[name]
            values = dict(system=system, arch=arch, ID=distro or "", machine=machine, release="1", uid="1000",
                          home="/home/test", boot="1", sudo="/bin/sudo", sudo_uid="0")
            raw = "".join(f"{key}\t{value}\n" for key, value in values.items()).encode()
            return SimpleNamespace(shell=lambda script: SimpleNamespace(stdout=raw))

        def start(root, plan, host, identity):
            started.append(host.id)
            self.assertEqual(host.id, identity.host_id)
            if host.id == "netbsd":
                raise ValueError("test rejection")
            return dict(status="PASS")

        for file in ("terminal", "collected"):
            atomic_json(root / "hosts/debian" / (file + ".json"),
                        dict(operation="operation", host="debian", status="FAIL"))
        self.enterContext(patch.object(coordinator, "SSH", side_effect=probe))
        self.enterContext(patch.object(coordinator, "dispatch", side_effect=start))
        sleep = self.enterContext(patch("lurker_lab.common.contact.time.sleep"))
        records = coordinator.coordinate(root, plan, site)
        self.assertEqual(tuple(records), HOST_IDS)
        self.assertNotIn("debian", contacted)
        self.assertEqual(records["debian"]["status"], "FAIL")
        self.assertEqual(records["netbsd"]["status"], "ERROR")
        self.assertEqual(records["freebsd"]["status"], "PASS")
        sleep.assert_called_once_with(30)
        self.assertEqual(len(started), 8)
        for key in ("ubuntu", "gentoo"):
            self.assertNotIn(key, started)
            self.assertEqual(records[key]["status"], "BLOCKED")
