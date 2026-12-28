from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch
import subprocess
import tempfile
import unittest

from lurker_build.common import console
from lurker_build.common.records import read_json
from lurker_build.common.transport.contact import contacts
from lurker_build.common.inventory import load_site
from lurker_build.common.transport.ssh import RemoteCommandError, RemoteError, RemoteTimeout, SSH, inspect_hosts, parse_identity


SITE = load_site(Path(__file__).resolve().parents[2] / "tests/fixtures/local-site.toml")


def probe(host_id="debian", machine="machine-1"):
    host = SITE.hosts[host_id]
    values = {
        "system": "Linux", "arch": "x86_64", "release": "6.12", "ID": host_id,
        "VERSION_ID": "13", "uid": "1001", "home": "/home/tester", "machine": machine,
        "boot": "boot-1", "sudo": "/usr/bin/sudo", "sudo_uid": "0",
    }
    return "".join(f"{key}\t{value}\n" for key, value in values.items()).encode()


class SSHTests(unittest.TestCase):
    def test_isolated_ssh_configuration_preserves_strict_verification(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "ssh config"
            config.write_text("Host lab-host\n  HostName 127.0.0.1\n")
            with patch.dict("os.environ", {"LURKER_LAB_SSH_CONFIG": str(config)}), \
                 patch("subprocess.run", return_value=subprocess.CompletedProcess([], 0, b"", b"")) as run:
                SSH(SITE.hosts["debian"]).run(["/usr/bin/true"])
            argv = run.call_args.args[0]
            self.assertEqual(argv[argv.index("-F") + 1], str(config))
            self.assertIn("-oStrictHostKeyChecking=yes", argv)

    def test_command_failure_and_transport_failure_are_distinct(self):
        transport = SSH(SITE.hosts["debian"])
        with patch("subprocess.run", return_value=subprocess.CompletedProcess([], 7, b"", b"failure")):
            with self.assertRaises(RemoteCommandError) as failure:
                transport.run(["/usr/bin/false"])
            self.assertEqual(failure.exception.returncode, 7)
        with patch("subprocess.run", return_value=subprocess.CompletedProcess([], 255, b"", b"unreachable")):
            with self.assertRaises(RemoteError) as failure:
                transport.run(["/usr/bin/true"])
            self.assertNotIsInstance(failure.exception, RemoteCommandError)

    def test_strict_transport_and_argument_quoting(self):
        with patch("subprocess.run", return_value=subprocess.CompletedProcess([], 0, b"", b"")) as run:
            SSH(SITE.hosts["debian"]).run(["/usr/bin/python3", "-c", "print('$value; `literal`')"])
        argv = run.call_args.args[0]
        self.assertIn("-oStrictHostKeyChecking=yes", argv)
        self.assertIn("-oBatchMode=yes", argv)
        self.assertEqual(argv[-2], "qa-debian")
        import shlex
        self.assertEqual(shlex.split(argv[-1])[-1], "print('$value; `literal`')")

    def test_local_and_banner_timeouts_are_distinct_from_other_ssh_failures(self):
        transport = SSH(SITE.hosts["debian"])
        with patch("subprocess.run", side_effect=subprocess.TimeoutExpired("ssh", 60)), self.assertRaises(RemoteTimeout):
            transport.run(["/usr/bin/true"])
        refusal = subprocess.CompletedProcess([], 255, b"", b"Connection timed out during banner exchange\r\n")
        with patch("subprocess.run", return_value=refusal), self.assertRaises(RemoteTimeout):
            transport.run(["/usr/bin/true"])

    def test_identity_guards(self):
        host = SITE.hosts["debian"]
        self.assertEqual(parse_identity(host, probe()).uid, 1001)
        for old, new in ((b"ID\tdebian", b"ID\tubuntu"), (b"uid\t1001", b"uid\t0"), (b"sudo_uid\t0", b"sudo_uid\t1")):
            with self.subTest(old=old), self.assertRaises(ValueError):
                parse_identity(host, probe().replace(old, new))
        with self.assertRaises(ValueError):
            parse_identity(host, probe() + b"uid\t1001\n")

    def test_reconnecting_a_host_leaves_other_hosts_and_stage_progress_untouched(self):
        hosts = SITE.select(["debian", "ubuntu"]).hosts
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        output = self.enterContext(console.operation(root, "Build", hosts, json_mode=True))
        pool = self.enterContext(ThreadPoolExecutor(max_workers=2))
        offline = {"ubuntu"}

        class FakeSSH:
            def __init__(self, host):
                self.name = host.id

            def shell(self, script):
                if self.name in offline:
                    offline.remove(self.name)
                    raise RemoteError("offline")
                return subprocess.CompletedProcess([], 0, probe(self.name, self.name), b"")

        _, resolve = contacts(pool, hosts, "2099-01-01T00:00:00Z", FakeSSH)
        self.assertEqual(output.phase_done, 2)
        output.stage("Build packages", 1, 2)
        output.progress("debian", "Verified", status="PASS")
        with patch("lurker_build.common.transport.contact.time.sleep"):
            identity, error = resolve("ubuntu")
        self.assertIsNone(error)
        self.assertEqual(identity.host_id, "ubuntu")
        self.assertEqual(output.phase_done, 1)
        self.assertEqual(read_json(root / "hosts/debian/state.json")["status"], "PASS")

    def test_all_aliases_are_compared_before_mutation(self):
        class FakeSSH:
            def __init__(self, host):
                self.host = host

            def shell(self, script):
                return subprocess.CompletedProcess([], 0, probe(self.host.id), b"")

        identities, errors = inspect_hosts(SITE.select(["debian", "ubuntu"]).hosts.values(), FakeSSH)
        self.assertEqual(set(identities), {"debian", "ubuntu"})
        self.assertEqual(set(errors), set(identities))
        self.assertIn("duplicate native machine identity", errors["debian"])

    def test_duplicate_machine_blocks_both_aliases_even_when_one_profile_is_wrong(self):
        for change in (b"ID\tdebian", b"arch\tx86_64"):
            with self.subTest(change=change):
                class FakeSSH:
                    def __init__(self, host):
                        self.host = host

                    def shell(self, script):
                        raw = probe("debian")
                        if self.host.id == "ubuntu" and change.startswith(b"arch"):
                            raw = probe("ubuntu").replace(change, b"arch\tarm64")
                        return subprocess.CompletedProcess([], 0, raw, b"")

                identities, errors = inspect_hosts(SITE.select(["debian", "ubuntu"]).hosts.values(), FakeSSH)
                self.assertEqual(set(identities), {"debian"})
                self.assertEqual(set(errors), {"debian", "ubuntu"})
                self.assertTrue(all("duplicate native machine identity" in reason for reason in errors.values()))
                self.assertIn("unexpected native OS", errors["ubuntu"])

if __name__ == "__main__":
    unittest.main()
