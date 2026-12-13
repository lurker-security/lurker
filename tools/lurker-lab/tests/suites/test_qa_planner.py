from dataclasses import replace
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile
import unittest
from unittest.mock import patch

from lurker_lab.common.inventory import HOST_IDS, load_site
from lurker_lab.common.records import read_json, sha256_file
from lurker_lab.suites.inputs_transfer import pack_inputs, unpack_inputs
from lurker_lab.suites.qa_planner import prepare_qa
from test_planner import tool_identity


class PackagePlannerTests(unittest.TestCase):
    def test_direct_package_without_git_ssh_or_build_history(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            site = load_site(Path(__file__).resolve().parents[2] / "examples/site.toml")
            site = replace(site, output_root=root / "output", fixture_cache=root / "cache")
            package = root / "input/debian/example.deb"
            package.parent.mkdir(parents=True)
            package.write_bytes(b"opaque until native inspection")
            version = tool_identity()
            with patch("subprocess.Popen", side_effect=AssertionError("unexpected subprocess")), \
                 patch("lurker_lab.common.ssh.SSH.run", side_effect=AssertionError("unexpected SSH")):
                archive = prepare_qa(site, root / "input", version=version)
            package.unlink()
            with zipfile.ZipFile(archive / "tools.zip") as tools:
                self.assertFalse(any(name.startswith("lurker_lab/build/") for name in tools.namelist()))
                self.assertNotIn("lurker_lab/environment/worker.py", tools.namelist())
            command = ("import sys;sys.path.insert(0,sys.argv[1]);"
                       "from lurker_lab.suites import worker;"
                       "from lurker_lab.common.version import tools_identity;"
                       "from lurker_lab.suites.qa_catalog import qa_catalog;"
                       "import jinja2;assert tools_identity()['commit']==sys.argv[2];"
                       "assert len(qa_catalog(reboot_hosts=set())[1])==1905")
            subprocess.run([sys.executable, "-ISB", "-c", command, str(archive / "tools.zip"), version["commit"]],
                           cwd=root, check=True)
            assignments = read_json(archive / "packages.json")
            self.assertEqual(set(assignments), set(HOST_IDS))
            self.assertIn("problem", assignments["ubuntu"])
            self.assertEqual(sha256_file(archive / "packages/debian/example.deb"), assignments["debian"]["sha256"])
            transfer = pack_inputs(archive, root / "inputs.tar.gz")
            frozen = unpack_inputs(root / "inputs.tar.gz", transfer["sha256"], root / "worker")
            self.assertEqual(frozen["catalog"]["kind"], "qa")
            self.assertEqual(len(frozen["plan"]["plan"]), 1905)
            self.assertFalse(any(name.startswith(("packages/", "source", "profiles")) for name in frozen["files"]))
