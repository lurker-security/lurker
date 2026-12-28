from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_build.engine import coordinator
from lurker_build.common.inventory import HOST_IDS, load_site
from lurker_build.common.records import atomic_json
from lurker_build.common.transport.ssh import NATIVE_IDENTITIES, RemoteError


class CoordinatorTests(unittest.TestCase):
    def test_queued_target_has_its_own_deadline_and_collection_cannot_reset_it(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        plan = dict(output="packages")
        start = datetime(2026, 1, 1, tzinfo=timezone.utc)
        clock = self.enterContext(patch.object(coordinator, "utc_now", return_value=start))
        first = coordinator.assignment(root / "one", plan, False)
        clock.return_value += timedelta(minutes=30)
        second = coordinator.assignment(root / "two", plan, False)
        self.assertEqual(first["deadline"], "2026-01-01T00:45:00.000Z")
        self.assertEqual(second["deadline"], "2026-01-01T01:15:00.000Z")
        self.assertEqual(coordinator.assignment(root / "one", plan, False), first)
        with self.assertRaisesRegex(ValueError, "no dispatched"):
            coordinator.assignment(root / "two", plan, True)
        atomic_json(root / "one/progress.json", {"intent": True})
        atomic_json(root / "one/request.json", first)
        clock.return_value += timedelta(hours=2)
        recovery = coordinator.assignment(root / "one", plan, True)
        self.assertEqual(recovery["deadline"], first["deadline"])
        self.assertEqual(recovery["collect_until"], "2026-01-01T02:35:00.000Z")

    def test_eleven_hosts_duplicate_retry_and_recovery(self):
        site = load_site(Path(__file__).resolve().parents[1] / "tests/fixtures/local-site.toml")
        plan = dict(operation="operation", deadline="2099-01-01T00:00:00Z",
                    hosts={key: asdict(host) for key, host in site.hosts.items()})
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        contacted = []
        started = []
        connections = {}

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
            connections[name] = SimpleNamespace(shell=lambda script: SimpleNamespace(stdout=raw))
            return connections[name]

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
        sleep = self.enterContext(patch("lurker_build.common.transport.contact.time.sleep"))
        records = coordinator.coordinate(root, plan, site)
        self.assertEqual(tuple(records), HOST_IDS)
        self.assertNotIn("debian", contacted)
        self.assertEqual(records["debian"]["status"], "FAIL")
        self.assertEqual(records["netbsd"]["status"], "ERROR")
        self.assertEqual(records["freebsd"]["status"], "PASS")
        self.assertEqual(sum(call.args[0] for call in sleep.call_args_list), 30)
        self.assertGreater(connections["freebsd"].deadline, 0)
        self.assertEqual(len(started), 8)
        for key in ("ubuntu", "gentoo"):
            self.assertNotIn(key, started)
            self.assertEqual(records[key]["status"], "BLOCKED")

    def test_offline_target_acknowledges_pause_and_resume_during_ssh_retry_delay(self):
        from lurker_build.common import control
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        site = load_site(Path(__file__).resolve().parents[1] / "tests/fixtures/local-site.toml")
        folder = root / "hosts/debian"
        plan = dict(operation="build-test", deadline="2099-01-01T00:00:00Z",
                    hosts={"debian": asdict(site.hosts["debian"])})
        waits, acknowledgements = [], []

        def delay(seconds):
            waits.append(seconds)
            previous = control.read(folder, control.ACK)
            acknowledgements.append(previous and previous["action"])
            action = {1: "pause", 2: "resume"}.get(len(waits), "abort")
            control.deliver(folder, {"sequence": len(waits), "action": action})

        with (patch.object(coordinator, "SSH", side_effect=RemoteError("offline")) as ssh,
              patch.object(coordinator.time, "sleep", side_effect=delay),
              patch.object(coordinator, "dispatch") as launch):
            result = coordinator.coordinate(root, plan, site)
        self.assertEqual(waits, [0.5, 0.25, 0.5])
        self.assertEqual(acknowledgements, [None, "pause", "resume"])
        self.assertEqual(result["debian"]["status"], "ABORTED")
        ssh.assert_called_once()
        launch.assert_not_called()

    def test_paused_queue_leaves_slot_free_and_aborted_queue_is_never_dispatched(self):
        from lurker_build.common import control
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        site = load_site(Path(__file__).resolve().parents[1] / "tests/fixtures/local-site.toml")
        site = SimpleNamespace(hosts=site.hosts, parallel_hosts=1)
        names = ["debian", "ubuntu", "fedora"]
        folders = {name: root / "hosts" / name for name in names}
        plan = dict(operation="build-test", deadline="2099-01-01T00:00:00Z",
                    hosts={key: asdict(site.hosts[key]) for key in names})
        control.deliver(folders["debian"], {"sequence": 1, "action": "pause"})
        control.deliver(folders["ubuntu"], {"sequence": 1, "action": "abort"})
        order = []

        def start(root, plan, host, identity):
            order.append(host.id)
            if host.id == "fedora":
                self.assertEqual(control.read(folders["debian"], control.ACK)["action"], "pause")
                control.deliver(folders["debian"], {"sequence": 2, "action": "resume"})
            return dict(status="PASS")

        resolve = lambda *a, **kw: (None, None)
        with patch.object(coordinator, "contacts", return_value=(names, resolve)), \
                patch.object(coordinator, "dispatch", side_effect=start):
            records = coordinator.coordinate(root, plan, site)
        self.assertEqual(order, ["fedora", "debian"])
        self.assertEqual(records["ubuntu"]["status"], "ABORTED")
        with patch.object(coordinator, "contacts", return_value=(["debian", "fedora"], resolve)), \
                patch.object(coordinator, "dispatch") as dispatch:
            recovered = coordinator.coordinate(root, plan, site, collecting=True)
        self.assertEqual(recovered["ubuntu"]["status"], "ABORTED")
        self.assertEqual(recovered["debian"]["status"], "ERROR")
        dispatch.assert_not_called()
