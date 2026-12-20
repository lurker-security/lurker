import json
import unittest
from unittest.mock import patch

from lurker_lab.common.transport.ssh import Identity
from lurker_lab.environment.sdk_inputs import JDK_MINIMUM, go_input, java_input, uv_input, version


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
        data = {"tag_name": "1.2.3", "assets": [{"name": "uv-installer.sh", "digest": "sha256:" + "a" * 64,
                                                 "browser_download_url": "https://untrusted.invalid/uv-installer.sh"}]}
        with patch("lurker_lab.environment.sdk_inputs.metadata", return_value=(json.dumps(data).encode(), {})):
            with self.assertRaisesRegex(ValueError, "installer origin"):
                uv_input()

    def test_temurin_jdk_uses_the_exact_native_release_and_archive(self):
        release = f"jdk-{JDK_MINIMUM}.0.5.1+2"
        name = f"OpenJDK{JDK_MINIMUM}U-jdk_x64_linux_hotspot_{JDK_MINIMUM}.0.5.1_2.tar.gz"
        base = f"https://github.com/adoptium/temurin{JDK_MINIMUM}-binaries/releases/download"
        package = {"name": name, "checksum": "a" * 64, "size": 10,
                   "link": f"{base}/{release.replace('+', '%2B')}/{name}"}
        asset = {"vendor": "eclipse", "release_name": release, "binary": {
            "architecture": "x64", "image_type": "jdk", "jvm_impl": "hotspot", "os": "linux", "package": package}}
        origin = {"sha256": "b" * 64}
        metadata = (json.dumps([asset]).encode(), origin)
        with patch("lurker_lab.environment.sdk_inputs.metadata", return_value=metadata) as resolve:
            self.assertEqual(java_input(self.identity), {"release": release, "url": package["link"],
                                                       "sha256": "a" * 64, "bytes": 10, "metadata": origin})
        self.assertIn(f"/latest/{JDK_MINIMUM}/", resolve.call_args.args[0])
        package["link"] = package["link"].replace("github.com/", "example.invalid/")
        with patch("lurker_lab.environment.sdk_inputs.metadata", return_value=(json.dumps([asset]).encode(), origin)):
            with self.assertRaisesRegex(ValueError, "archive origin"):
                java_input(self.identity)


if __name__ == "__main__":
    unittest.main()
