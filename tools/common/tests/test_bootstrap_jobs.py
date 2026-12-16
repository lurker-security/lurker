from pathlib import Path
import subprocess
import tempfile
import time
from types import SimpleNamespace
import unittest

from lurker_lab.common.transport.ssh import RemoteCommandError
from lurker_lab.common.transport.bootstrap_jobs import identity, observe, run


class LocalShell:
    host = SimpleNamespace(id="native-test")

    def shell(self, script, args):
        result = subprocess.run(["/bin/sh", "-c", script, "test-bootstrap", *args], capture_output=True)
        if result.returncode:
            raise RemoteCommandError(result.stderr.decode(), result.returncode)
        return result


class BootstrapJobTests(unittest.TestCase):
    def test_terminal_published_during_process_observation_wins_over_stopped(self):
        class CompletingShell(LocalShell):
            def shell(self, script, args):
                script = script.replace("for name in worker launcher; do",
                                        'printf "0\\n" > "$root/terminal"\nfor name in worker launcher; do')
                return super().shell(script, args)

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "job"
            root.mkdir(mode=0o700)
            (root / "claim").write_text(identity("a" * 32, "exit 0", []) + "\n")
            (root / "worker.pid").write_text("999999999\n")
            (root / "worker.signature").write_text("old process\n")
            result = observe(CompletingShell(), str(root), "a" * 32, "exit 0")
            self.assertEqual(result["status"], "terminal")
            self.assertEqual(result["exit"], 0)

    def test_reconnection_observes_one_installation_with_literal_arguments(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            job = str(root / "private/work/bootstrap/operation")
            destination = root / "literal $(bad) `name`"
            script = 'printf "%s\\n" "$2" >> "$1"; printf "%s" "$TMPDIR"; sleep 0.1'
            args = [str(destination), "one installation; $(nothing)"]
            first = observe(LocalShell(), job, "a" * 32, script, args, launch=True)
            self.assertIn(first["status"], ("running", "terminal"))
            for _ in range(100):
                second = observe(LocalShell(), job, "a" * 32, script, args, launch=True)
                if second["status"] == "terminal":
                    break
                time.sleep(0.01)
            self.assertEqual(second["exit"], 0)
            self.assertEqual(destination.read_text(), args[1] + "\n")
            self.assertEqual((Path(job) / "worker.log").read_text(), job)
            self.assertEqual(Path(job).stat().st_mode & 0o777, 0o700)
            self.assertEqual((root / "private/work").stat().st_mode & 0o777, 0o700)
            with self.assertRaises(RemoteCommandError):
                observe(LocalShell(), job, "b" * 32, script, args, launch=True)

    def test_failed_native_step_has_a_terminal_exit_and_preserved_log(self):
        with tempfile.TemporaryDirectory() as temporary:
            job = str(Path(temporary) / "job")
            with self.assertRaisesRegex(RemoteCommandError, "retained log"):
                run(LocalShell(), job, "a" * 32, 'printf "native failure\\n"; exit 19')
            self.assertEqual((Path(job) / "terminal").read_text().strip(), "19")
            self.assertIn("native failure", (Path(job) / "worker.log").read_text())

    def test_uncertain_claim_is_preserved_without_relaunch(self):
        with tempfile.TemporaryDirectory() as temporary:
            job = Path(temporary) / "job"
            job.mkdir(mode=0o700)
            state = observe(LocalShell(), str(job), "a" * 32, "exit 0", launch=True)
            self.assertEqual(state["status"], "uncertain")
            self.assertFalse((job / "worker.pid").exists())


if __name__ == "__main__":
    unittest.main()
