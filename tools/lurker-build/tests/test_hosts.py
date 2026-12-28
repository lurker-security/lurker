import contextlib
import io
import json
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from lurker_build.center.hosts import describe, edit, inventory
from lurker_build.common.transport.ssh import SSH
from lurker_build.engine.cli import main


class HostTests(unittest.TestCase):
    def setUp(self):
        root = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(root) / "site.toml"
        self.enterContext(patch.dict("os.environ", {"XDG_STATE_HOME": root}))

    def test_empty_site_until_first_save_and_remove_final_target(self):
        self.assertFalse(inventory(self.path).hosts)
        self.assertFalse(self.path.exists())
        site = edit(self.path, "add", "macos", {"ssh": "builder@mac", "port": 2202})
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        host = site.hosts["macos"]
        self.assertEqual(describe(host)["output_root"], "/opt/srv/build/lurker/workspace")
        with patch("subprocess.run") as run:
            run.return_value.returncode = 0
            SSH(host).run(["true"])
            self.assertEqual(run.call_args.args[0][-4:], ["-p", "2202", "builder@mac", "true"])
        edit(self.path, "remove", "macos", {})
        self.assertFalse(inventory(self.path).hosts)

    def test_bad_edits_are_atomic_and_preserve_operator_overrides(self):
        self.path.write_text("""# staging
output_root = "./state"
parallel_hosts = 3
[defaults]
build_jobs = 2
output_root = "~/build"
[hosts.debian]
ssh = "one" # primary
[hosts.debian.tools]
cargo = "/opt/bin/cargo"
""")
        old = inventory(self.path)
        site = edit(self.path, "edit", "debian", {"ssh": "two", "build_jobs": 8}, expected=old.sha256)
        self.assertEqual(site.hosts["debian"].tools["cargo"], "/opt/bin/cargo")
        self.assertIn("# primary", self.path.read_text())
        original = self.path.read_bytes()
        with self.assertRaisesRegex(ValueError, "inventory changed"):
            edit(self.path, "remove", "debian", {}, expected=old.sha256)
        for fields in (
            {"ssh": "-oProxyCommand"},
            {"ssh": "a\nb"},
            {"ssh": "a@b@c"},
            {"build_jobs": True},
            {"port": 65536},
            {"port": 0},
            {"build_jobs": 257},
            {"output_root": "/a/../b"},
            {"password": "never"},
            {"ssh": 123},
        ):
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                edit(self.path, "edit", "debian", fields)
        with self.assertRaisesRegex(ValueError, "duplicate SSH"):
            edit(self.path, "add", "ubuntu", {"ssh": "two"})
        with self.assertRaisesRegex(ValueError, "already configured"):
            edit(self.path, "add", "debian", {"ssh": "three"})
        self.assertEqual(original, self.path.read_bytes())
        edit(self.path, "remove", "debian", {})
        self.assertFalse(inventory(self.path).hosts)

    def test_concurrent_updates_serialize(self):
        names = ["debian", "ubuntu", "macos", "freebsd"]
        with ThreadPoolExecutor(4) as pool:
            list(pool.map(lambda host: edit(self.path, "add", host, {"ssh": host}), names))
        self.assertEqual(set(inventory(self.path).hosts), set(names))

    def test_cli_host_edits_and_port_reset(self):
        def run(*args):
            with contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(main(["hosts", *args, "--config", str(self.path)]), 0)
                return json.loads(output.getvalue())

        self.assertFalse(run("list"))
        self.assertEqual(run("add", "debian", "--ssh", "one", "--port", "2222")[0]["port"], 2222)
        self.assertEqual(run("edit", "debian", "--ssh", "two")[0]["port"], 2222)
        self.assertIsNone(run("edit", "debian", "--default-port")[0]["port"])
        self.assertFalse(run("remove", "debian"))
