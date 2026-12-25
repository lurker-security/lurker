from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.bsd.bsd_processes import active_references


class BsdReferenceProtocolTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("platform.system", return_value="FreeBSD"))

    def test_product_names_and_native_filtered_vnode_matches_are_both_retained(self):
        with tempfile.NamedTemporaryFile() as payload:
            calls = []
            def query(argv):
                calls.append(argv)
                text = "21 /bin/sh\n22 lurker-desktop\n" if argv[0] == "/bin/ps" else "USER CMD PID FD MOUNT INUM MODE SZ|DV R/W NAME\nuser python 23 mmap / 12 -r-- 64 r " + payload.name + "\n"
                return {"exit": 0, "stdout": text, "stderr": ""}
            result = active_references([payload.name], query)
            self.assertEqual(result["processes"], [22, 23])
            self.assertEqual(calls[1], ["/usr/bin/fstat", "-m", payload.name])

    def test_absent_payload_paths_do_not_turn_into_an_unfiltered_fstat_command(self):
        with tempfile.TemporaryDirectory() as directory:
            calls = []
            def query(argv):
                calls.append(argv)
                return {"exit": 0, "stdout": "21 /bin/sh\n", "stderr": ""}
            result = active_references([str(Path(directory) / "absent")], query)
            self.assertEqual((result["processes"], result["file_probes"]), ([], 0))
            self.assertEqual(len(calls), 1)

    def test_missing_inventory_and_ambiguous_ownership_do_not_claim_no_live_resources(self):
        with tempfile.NamedTemporaryFile() as payload:
            for output in ("", "UNKNOWN HEADER\n", "USER CMD PID FD MOUNT INUM MODE SZ|DV R/W NAME\nambiguous owner\n"):
                def query(argv):
                    return {"exit": 0, "stdout": "21 /bin/sh\n" if argv[0] == "/bin/ps" else output, "stderr": ""}
                with self.assertRaises(ValueError):
                    active_references([payload.name], query)

    def test_empty_freebsd_inventory_with_exited_process_warning_requires_a_quiet_rescan(self):
        with tempfile.NamedTemporaryFile() as payload:
            header = "USER CMD PID FD MOUNT INUM MODE SZ|DV R/W NAME\n"
            quiet = {"exit": 0, "stdout": header, "stderr": ""}
            churn = quiet | {"stderr": "fstat: kinfo_getfile(): No such process\n"}
            temporary_busy = quiet | {"stderr": "fstat: kinfo_getfile(): Device busy\n"}
            busy = quiet | {"stdout": header + f"user process 42 mmap / 12 -r-- 64 r {payload.name}\n"}
            initial = quiet | {"stdout": "21 /bin/sh\n"}

            def observations(*after_ps):
                replies = iter((initial, *after_ps))
                with patch("time.sleep"):
                    return active_references([payload.name], lambda argv: next(replies))

            self.assertEqual(observations(churn, quiet)["file_probes"], 2)
            self.assertEqual(observations(churn, busy)["processes"], [42])
            self.assertEqual(observations(churn, temporary_busy, churn, quiet)["file_probes"], 4)
            with self.assertRaisesRegex(ValueError, "did not settle"):
                observations(*(churn,) * 8)
            for diagnostic in (quiet | {"stderr": "unrelated warning\n"}, churn | {"stdout": busy["stdout"]}):
                with self.assertRaisesRegex(ValueError, "inventory is unavailable"):
                    observations(diagnostic)

    def test_dragonfly_header_alone_cannot_confirm_release(self):
        def query(argv):
            text = "21 /bin/sh\n" if argv[0] == "/bin/ps" else "USER CMD PID FD PATH INUM MODE SZ|DV R/W\n"
            return {"exit": 0, "stdout": text, "stderr": ""}
        with patch("platform.system", return_value="DragonFly"), self.assertRaisesRegex(ValueError, "unavailable"):
            active_references(["/work/image"], query, product_wide=False)

    def test_dragonfly_uses_the_wide_path_inventory_without_its_filename_filter(self):
        calls = []
        def query(argv):
            calls.append(argv)
            text = "21 /bin/sh\n" if argv[0] == "/bin/ps" else "USER CMD PID FD PATH INUM MODE SZ|DV R/W\nroot swapper 0 root / 1 drwx 0 r\nuser engine 23 mmap /usr/local/libexec/lurker/runtime 12 -r-- 64 r\n"
            return {"exit": 0, "stdout": text, "stderr": ""}
        with patch("platform.system", return_value="DragonFly"):
            result = active_references(["/usr/local/libexec/lurker/runtime"], query)
        self.assertEqual(result["processes"], [23])
        self.assertEqual(calls[1], ["/usr/bin/fstat", "-m", "-w"])

    def test_dragonfly_ignores_an_idle_desktop_only_for_fixture_release(self):
        def query(argv):
            if argv[0] == "/bin/ps":
                output = "21 lurker-desktop\n22 python\n23 engine\n"
            else:
                output = ("USER CMD PID FD PATH INUM MODE SZ|DV R/W\n"
                          "user python 22 cwd /fixture/mount/subdirectory 10 drwx 0 r\n"
                          "user engine 23 mmap /usr/local/libexec/lurker/runtime 12 -r-- 64 r\n")
            return {"exit": 0, "stdout": output, "stderr": ""}
        with patch("platform.system", return_value="DragonFly"):
            self.assertEqual(active_references(["/fixture/mount"], query, product_wide=False)["processes"], [22])
            self.assertEqual(active_references(["/fixture/mount"], query)["processes"], [21, 23])


@unittest.skipUnless(platform.system() in {"FreeBSD", "DragonFly"}, "native BSD fstat observations are required")
class NativeBsdReferenceTests(unittest.TestCase):
    def test_native_memory_mapping_is_observed_then_disappears_after_natural_exit(self):
        with tempfile.TemporaryDirectory() as directory:
            payload, ready = Path(directory) / "payload", Path(directory) / "ready"
            payload.write_bytes(b"native mapped-file protocol fixture\n")
            code = "import mmap,pathlib,sys;f=open(sys.argv[1],'rb');m=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ);f.close();pathlib.Path(sys.argv[2]).write_text('ready');sys.stdin.buffer.read(1);m.close()"
            process = subprocess.Popen([sys.executable, "-I", "-B", "-c", code, str(payload), str(ready)], stdin=subprocess.PIPE,
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                import time
                deadline = time.monotonic() + 5
                while not ready.exists() and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertTrue(ready.exists())
                def query(argv):
                    # Package mutation uses this inventory as administrator.
                    result = subprocess.run([shutil.which("sudo"), "-n", *argv], capture_output=True, text=True, timeout=10)
                    return {"exit": result.returncode, "stdout": result.stdout, "stderr": result.stderr}
                busy = active_references([str(payload)], query)
                self.assertIn(process.pid, busy["processes"])
            finally:
                process.communicate(b"x", timeout=10)
            self.assertEqual(process.returncode, 0)
            self.assertNotIn(process.pid, active_references([str(payload)], query)["processes"])
