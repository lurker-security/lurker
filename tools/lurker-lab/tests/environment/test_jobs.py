from dataclasses import asdict
from pathlib import Path
import os
import subprocess
import sys
import time
import zipfile
from unittest.mock import patch
import tempfile
import unittest

from lurker_lab.common.inventory import load_site
from lurker_lab.common.transport.jobs import birth_signature, launch_job, live_identity, observe_job, process_identity
from lurker_lab.common.records import atomic_json, sha256_file
from lurker_lab.environment.report_runtime import inventory


class JobTests(unittest.TestCase):
    def test_ambiguous_request_is_rejected_before_a_launch_claim(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            request, tools, job = root / "request.json", root / "tools.zip", root / "job"
            tools.write_bytes(b"fixed tools")
            for data in (b'{"token":"first","token":"second"}', b'{"token":NaN}'):
                request.write_bytes(data)
                with self.assertRaises(ValueError):
                    launch_job(job, request, sha256_file(request), tools, sha256_file(tools), "lurker_lab.suites.worker")
                self.assertFalse(job.exists())

    def test_process_identity_is_stable_when_the_callers_locale_changes(self):
        expected = process_identity(os.getpid())
        self.assertTrue(expected)
        with patch.dict(os.environ, {"LC_ALL": "unavailable-fixture-locale"}):
            self.assertEqual(process_identity(os.getpid()), expected)
            self.assertEqual(os.environ["LC_ALL"], "unavailable-fixture-locale")

    def test_explicit_utc_child_identity_survives_a_different_observer_timezone(self):
        record = {"pid": os.getpid(), "signature": process_identity(os.getpid(), "UTC"), "signature_tz": "UTC"}
        with patch.dict(os.environ, {"TZ": "America/New_York"}):
            self.assertTrue(live_identity(record))
            legacy = {"pid": os.getpid(), "signature": process_identity(os.getpid())}
            self.assertTrue(live_identity(legacy))
        self.assertTrue(live_identity(record))
        with self.assertRaises(ValueError):
            process_identity(os.getpid(), "unknown")

    def test_native_process_birth_does_not_resolve_ps_from_a_private_path(self):
        expected=process_identity(os.getpid(),'UTC')
        with patch.dict(os.environ,{'PATH':'/unavailable/private-tools'}):
            self.assertEqual(process_identity(os.getpid(),'UTC'),expected)

    def test_linux_birth_uses_kernel_ticks_and_distinguishes_boots(self):
        with (patch('lurker_lab.common.transport.jobs.platform.system', return_value='Linux'),
              patch('lurker_lab.common.transport.jobs.linux_process_boot', return_value='original-boot') as boot,
              patch('lurker_lab.common.transport.jobs.linux_process_stat', return_value={'start_ticks': 321}) as stat,
              patch('lurker_lab.common.transport.jobs.process_identity', side_effect=['old wall time', 'new wall time']) as ps):
            record = {'pid': 42, 'signature': birth_signature(42, 'UTC'), 'signature_tz': 'UTC'}
            self.assertTrue(live_identity(record))
            ps.assert_not_called()
            boot.return_value = 'different-boot'
            self.assertFalse(live_identity(record))
            boot.return_value = 'original-boot'
            stat.return_value = {'start_ticks': 322}
            self.assertFalse(live_identity(record))

    def test_terminal_receipt_is_observed_without_relaunch(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            request = root / "request.json"
            tools = root / "tools.zip"
            atomic_json(request, {"token": "a" * 32})
            tools.write_bytes(b"fixed tools")
            job = root / "job"
            job.mkdir(mode=0o700)
            claim = {"token": "a" * 32, "request_sha256": sha256_file(request),
                     "tools_sha256": sha256_file(tools), "module": "lurker_lab.environment.worker"}
            atomic_json(job / "claim.json", claim)
            atomic_json(job / "terminal.json", {"status": "PASS"})
            with patch("subprocess.Popen") as popen:
                for _ in range(2):
                    result = launch_job(job, request, sha256_file(request), tools, sha256_file(tools), claim["module"])
                    self.assertEqual(result["result"], {"status": "PASS"})
                popen.assert_not_called()
            atomic_json(request, {"token": "b" * 32})
            with self.assertRaisesRegex(ValueError, "claim differs"):
                launch_job(job, request, sha256_file(request), tools, sha256_file(tools), claim["module"])

    def test_live_worker_and_uncertain_claim(self):
        import os
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.assertEqual(observe_job(root)["status"], "uncertain")
            atomic_json(root / "worker.json", {"pid": os.getpid(), "signature": process_identity(os.getpid())})
            self.assertEqual(observe_job(root)["status"], "running")
            atomic_json(root / "worker.json", {"pid": os.getpid(), "signature": "old process"})
            self.assertEqual(observe_job(root)["status"], "stopped")

    def test_process_check_timeout_keeps_the_original_worker_pending_for_recheck(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            original = {"pid": 42, "signature": "recorded process birth"}
            atomic_json(root / "worker.json", original)
            with patch("lurker_lab.common.transport.jobs.process_identity", side_effect=subprocess.TimeoutExpired("ps", 10)):
                state = observe_job(root)
                self.assertEqual((state["status"], state["worker"]), ("process-check-pending", original))
                atomic_json(root / "terminal.json", {"status": "PASS"})
                self.assertEqual(observe_job(root)["result"], {"status": "PASS"})

    def test_native_worker_imports_only_the_verified_explicit_report_runtime(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            site = root / "runtime"
            site.mkdir()
            (site / "native_report_fixture.py").write_text("VALUE='verified private runtime'\n")
            runtime = {"python": sys.executable, "context": {"python": {"sha256": sha256_file(Path(sys.executable).resolve())}},
                       "site": str(site), "files": inventory(site)}
            request, tools, job = root / "request.json", root / "tools.zip", root / "job"
            config = root / "site.toml"
            example = Path(__file__).resolve().parents[2] / "examples/site.toml"
            config.write_text(example.read_text().replace("/srv/build/lurker", str(root / "lab")))
            site_data = load_site(config, package_qa=True)
            host = site_data.hosts["debian"]
            atomic_json(request, {"token": "a" * 32, "python": sys.executable, "report_runtime": runtime,
                                  "host": asdict(host), "identity": {"home": str(root)}})
            worker = "import json,os,pathlib,sys,native_report_fixture\ndef main():\n pathlib.Path(sys.argv[2],'terminal.json').write_text(json.dumps({'status':native_report_fixture.VALUE,'tmp':os.environ['TMPDIR'],'uv':os.environ['UV_CACHE_DIR']}))\n return 0\n"
            with zipfile.ZipFile(tools, "w") as archive:
                archive.writestr("lurker_lab/__init__.py", "")
                archive.writestr("lurker_lab/suites/__init__.py", "")
                archive.writestr("lurker_lab/suites/worker.py", worker)
            result = launch_job(job, request, sha256_file(request), tools, sha256_file(tools), "lurker_lab.suites.worker")
            deadline = time.monotonic() + 5
            while result["status"] == "running" and time.monotonic() < deadline:
                time.sleep(0.01)
                result = observe_job(job)
            self.assertEqual(result["status"], "terminal")
            self.assertEqual(result["result"], {"status": "verified private runtime",
                                                "tmp": str(root / "lab/tmp"), "uv": str(root / "lab/cache/uv")})
            self.assertEqual(set((root / "lab").iterdir()), set(site_data.roots.values()))
            self.assertEqual((job / "request.json").read_bytes(), request.read_bytes())
            self.assertEqual(sha256_file(job / "request.json"), sha256_file(request))
            atomic_json(request, {"token": "b" * 32})
            self.assertNotEqual((job / "request.json").read_bytes(), request.read_bytes())
            config = root / "site.toml"
            example = Path(__file__).resolve().parents[2] / "examples/site.toml"
            config.write_text(example.read_text().replace("/srv/build/lurker", str(root / "lab")))
            site_data = load_site(config, package_qa=True)
            host = site_data.hosts["debian"]
            atomic_json(request, {"token": "a" * 32, "python": sys.executable, "report_runtime": runtime,
                                  "host": asdict(host), "identity": {"home": str(root)}})
            (site / "native_report_fixture.py").write_text("VALUE='changed runtime'\n")
            with patch("subprocess.Popen") as popen:
                with self.assertRaisesRegex(ValueError, "differs from its setup"):
                    launch_job(root / "new-job", request, sha256_file(request), tools, sha256_file(tools), "lurker_lab.suites.worker")
                popen.assert_not_called()
            self.assertFalse((root / "new-job").exists())


if __name__ == "__main__":
    unittest.main()
