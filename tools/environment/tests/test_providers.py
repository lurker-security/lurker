from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.environment.profiles import bsd_python, load_profile
from lurker_lab.environment.providers import alternatives


class ProviderTests(unittest.TestCase):
    def test_native_installers_use_the_profile_package_even_with_user_python(self):
        for host, prefix in (("freebsd", "/usr/local/bin"), ("netbsd", "/usr/pkg/bin")):
            profile = load_profile(host) | {"probe_host": SimpleNamespace(id=host, tools={})}
            package = next(name for name in profile["packages"] if name.startswith("python3"))
            self.assertEqual(bsd_python(host), prefix + "/" + package.replace("python3", "python3."))
            with patch("lurker_lab.environment.providers.tool_probe") as probe:
                probe.return_value = {"status": "ready", "observed": {"version": "Python 3.14.0"}}
                self.assertEqual(alternatives(profile, {package: None}), {})

    def test_incomplete_jdk_and_old_go_are_not_alternatives(self):
        profile = load_profile("archlinux") | {"probe_host": SimpleNamespace(id="archlinux", tools={})}
        installed = {"go": None, "jdk-openjdk": None, "fuse3": None}
        with tempfile.TemporaryDirectory() as home, patch("lurker_lab.environment.providers.tool_probe") as probe:
            probe.return_value = {"status": "ready", "observed": {
                "exit": 0, "version": "go version go1.25.1", "java_home": home}}
            self.assertEqual(alternatives(profile, installed), {})
            for name in ("bin/javac", "bin/jlink", "jmods/java.base.jmod"):
                path = Path(home, name)
                path.parent.mkdir(exist_ok=True)
                path.touch(mode=0o700)
            self.assertEqual(set(alternatives(profile, installed)), {"jdk-openjdk"})
