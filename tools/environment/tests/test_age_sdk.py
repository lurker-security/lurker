from dataclasses import replace
import io
from pathlib import Path
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.inventory import load_site
from lurker_lab.environment.age_sdk import prepare


class AgeSDKTests(unittest.TestCase):
    def test_native_archive_install_is_reused_without_resolving_a_new_release(self):
        host = load_site(Path(__file__).resolve().parents[2] / "conf/site.toml.example").hosts["debian"]
        host = replace(host, tools={})
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive = root / "age.tar.gz"
            binary = b"#!/bin/sh\nif [ \"$1\" = --help ]; then echo '-pq'; else echo v1.4.0; fi\n"
            with tarfile.open(archive, "w:gz") as output:
                for name in ("age", "age-keygen"):
                    member = tarfile.TarInfo("age/" + name)
                    member.size, member.mode = len(binary), 0o755
                    output.addfile(member, io.BytesIO(binary))
            with patch("lurker_lab.environment.age_sdk.resolve_tool", return_value=None), \
                 patch("lurker_lab.environment.age_sdk.release_input", return_value={"version": "1.4.0"}) as resolve, \
                 patch("lurker_lab.environment.age_sdk.fetch_pinned", return_value=archive):
                tools, changes, records = prepare(host, SimpleNamespace(system="Linux", uid=1401), {}, root / "cache", root, apply=True)
                self.assertEqual(len(changes), 1)
                self.assertEqual(set(tools), {"age", "age-keygen"})
                self.assertEqual(records[0]["status"], "ready")
                _, changes, records = prepare(host, SimpleNamespace(system="Linux", uid=1401), {}, root / "cache", root, apply=False)
                self.assertEqual(changes, [])
                self.assertEqual(records[0]["status"], "ready")
                explicit = replace(host, tools={"age": "/configured/age"})
                tools, changes, records = prepare(explicit, SimpleNamespace(system="Linux", uid=1401),
                                                  {}, root / "cache", root, apply=True)
                self.assertEqual((tools, changes, records[0]["status"]), ({}, [], "blocked"))
                resolve.assert_called_once()


if __name__ == "__main__":
    unittest.main()
