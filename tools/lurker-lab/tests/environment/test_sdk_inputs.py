import json
import unittest
from unittest.mock import patch

from lurker_lab.common.ssh import Identity
from lurker_lab.environment.sdk_inputs import go_input, uv_input, version


class InputTests(unittest.TestCase):
    identity = Identity("debian", "Linux", "x86_64", "6.12", "debian", "13", 1401,
                        "/home/labqa", "fixture", "boot", "/usr/bin/sudo")

    def test_release_versions_exclude_prereleases(self):
        self.assertEqual(version("1.27.4"), "1.27.4")
        for value in ("1.28rc1", "latest", "../file", "1.27.4\n"):
            with self.assertRaises(ValueError):
                version(value)

    def test_go_selects_native_stable_archive(self):
        values = [{"stable": False, "version": "go1.28rc1"},
                  {"stable": True, "version": "go1.27.4", "files": [
                      {"os": "linux", "arch": "amd64", "kind": "archive",
                       "filename": "go1.27.4.linux-amd64.tar.gz", "sha256": "a" * 64, "size": 10}]}]
        with patch("lurker_lab.environment.sdk_inputs.metadata", return_value=(json.dumps(values).encode(), {})):
            result = go_input(self.identity)
        self.assertEqual(result["version"], "1.27.4")
        self.assertEqual(result["sha256"], "a" * 64)
        self.assertEqual(result["url"], "https://go.dev/dl/go1.27.4.linux-amd64.tar.gz")

    def test_uv_rejects_unexpected_download_origin(self):
        data = {"info": {"version": "0.13.13"}, "urls": [
            {"filename": "uv-py3-none-manylinux_2_17_x86_64.whl", "yanked": False,
             "url": "https://untrusted.invalid/uv.whl"}]}
        with patch("lurker_lab.environment.sdk_inputs.metadata", return_value=(json.dumps(data).encode(), {})):
            with self.assertRaisesRegex(ValueError, "distribution host"):
                uv_input(self.identity)


if __name__ == "__main__":
    unittest.main()
