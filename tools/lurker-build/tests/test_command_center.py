"""Exercise the real coordinator across processes. No connection leaves the test."""

import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import lurker_build
from lurker_build.center.service import CommandCenter
from lurker_build.common.records import atomic_json, read_json, sha256_file
from lurker_build.common.source import local_files
from lurker_build.common.transport.collection_lock import collecting


class CommandCenterTests(unittest.TestCase):
    def setUp(self):
        self.temp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.repo = self.temp / "product"
        self.config = self.temp / "site.toml"
        self.config.write_text(
            f'output_root = "{self.temp}/data"\nparallel_hosts = 1\n[defaults]\nbuild_jobs = 2\n[hosts]\n'
        )
        self.center = CommandCenter(self.config, self.repo)
        self.center.edit("add", "debian", {"ssh": "example-debian"})
        self.center.edit("add", "fedora", {"ssh": "example-fedora"})
        self.base = self.temp / "data/build"
        subprocess.run(["git", "init", "-q", str(self.repo)], check=True)
        source = self.repo / "lurker"
        source.mkdir()
        (source / "Cargo.toml").write_text('[workspace.package]\nversion = "1.2.3"\n')
        (source / "Cargo.lock").write_text("original")
        data = self.repo / "tools/lurker-build/src/lurker_build/common/dependencies"
        data.mkdir(parents=True)
        (data / "folders.json").write_text('{"gocryptfs":{"go_minimum":"1.29"}}')
        (data / "setup.json").write_text('{"jdk":{"minimum":28}}')
        self.commit()
        # Keep fixture construction independent of whether the developer's tree is dirty.
        files = {name: sha256_file(path) for name, path in local_files(Path(lurker_build.__file__).parent)}
        identity = {"schema": 1, "commit": "a" * 40, "tree": "b" * 40, "files": files}
        self.enterContext(patch("lurker_build.engine.plan.tools_identity", return_value=identity))
        ssh = self.temp / "ssh"
        ssh.write_text("""#!/bin/sh
cd "$(dirname "$0")" || exit 1
for arg do
    case "$arg" in example-*) echo "$arg" >> contacts ;; esac
done
until test -e ready; do sleep 0.05; done
echo "fixture declined token=private" >&2
exit 1
""")
        ssh.chmod(0o700)
        self.enterContext(patch.dict(os.environ, {"PATH": str(self.temp) + os.pathsep + os.environ["PATH"]}))
        self.addCleanup(self.release)

    def commit(self):
        subprocess.run(["git", "-C", str(self.repo), "add", "."], check=True)
        subprocess.run(
            [
                "git",
                "-C",
                str(self.repo),
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@invalid",
                "commit",
                "-qm",
                "fixture",
            ],
            check=True,
        )

    def release(self):
        (self.temp / "ready").touch()
        if self.base.exists():
            self.wait_for(lambda: all(not collecting(root) for root in self.base.glob("build-*")))

    def wait_for(self, predicate):
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline:
            result = predicate()
            if result:
                return result
            time.sleep(0.035)
        logs = [path.read_text()[-800:] for path in self.base.glob("*/runner.log")]
        self.fail(f"Coordinator timed out. {logs}")

    def test_detached_job_control_and_inventory_conflicts_across_clients(self):
        operation = self.center.start(["debian"], kind="validate")
        other = CommandCenter(self.config, self.repo)
        job = operation + ":debian"
        self.wait_for((self.temp / "contacts").exists)
        self.assertTrue(collecting(self.base / operation))
        self.assertTrue(other.snapshot()["hosts"][0]["busy"])
        with self.assertRaisesRegex(ValueError, "active"):
            other.edit("remove", "debian", {})
        with self.assertRaisesRegex(ValueError, "outstanding"):
            other.start(["debian"])
        other.action(job, "pause")
        self.assertEqual(self.center.snapshot()["jobs"][0]["status"], "PAUSING")
        (self.temp / "ready").touch()
        self.wait_for(lambda: self.center.snapshot()["jobs"][0]["status"] == "PAUSED")
        with self.assertRaisesRegex(ValueError, "Cannot pause"):
            self.center.action(job, "pause")
        other.action(job, "abort")
        self.release()
        entry = other.snapshot()["jobs"][0]
        self.assertEqual(entry["status"], "ABORTED")
        self.assertEqual(entry["kind"], "validate")
        self.assertEqual(entry["actions"], ["retry"])
        self.assertIn("Aborted before worker launch", other.logs(job)["text"])
        with self.assertRaisesRegex(ValueError, "Cannot resume"):
            other.action(job, "resume")
        self.assertEqual(len(other.snapshot()["jobs"]), 1)

    def test_resume_releases_paused_queue_and_collect_cannot_repeat_it(self):
        op = self.center.start(["fedora"])
        job = f"{op}:fedora"
        self.wait_for((self.temp / "contacts").exists)
        self.center.action(job, "pause")
        (self.temp / "ready").touch()
        self.wait_for(lambda: self.center.snapshot()["jobs"][0]["status"] == "PAUSED")
        self.center.action(job, "resume")
        self.release()
        self.assertEqual(self.center.snapshot()["jobs"][0]["status"], "BLOCKED")
        # Simulate a coordinator stopping after receipt storage but before publication.
        (self.base / op / "results.json").unlink()
        self.assertEqual(self.center.snapshot()["jobs"][0]["status"], "INTERRUPTED")
        self.assertEqual(self.center.action(job, "collect"), op)
        self.release()
        self.assertEqual(self.center.snapshot()["jobs"][0]["status"], "BLOCKED")
        self.assertEqual((self.temp / "contacts").read_text().splitlines(), ["example-fedora"])

    def test_retry_pins_one_host_and_original_commit_with_new_operation(self):
        (self.temp / "ready").touch()
        original = self.center.start()
        self.release()
        jobs = self.center.snapshot()["jobs"]
        self.assertEqual([job["host"] for job in jobs], ["debian", "fedora"])
        self.assertEqual([job["status"] for job in jobs], ["BLOCKED", "BLOCKED"])
        self.assertNotIn("private", self.center.logs(jobs[0]["id"])["text"])
        (self.repo / "lurker/Cargo.lock").write_text("new source")
        self.commit()
        retry = self.center.action(jobs[1]["id"], "retry")
        self.release()
        self.assertNotEqual(retry, original)
        new = self.center.snapshot()["jobs"][0]
        self.assertEqual(new["retry_of"], jobs[1]["id"])
        self.assertEqual(new["commit"], jobs[1]["commit"])
        self.assertEqual(new["host"], "fedora")
        result = read_json(self.base / retry / "results.json")
        self.assertEqual(list(result["hosts"]), ["fedora"])
        self.assertEqual(result["retry_of"], jobs[1]["id"])
        self.assertEqual(
            (self.temp / "contacts").read_text().splitlines(),
            ["example-debian", "example-fedora", "example-fedora"],
        )

    def test_release_retry_recognizes_an_idle_archive_without_dashboard_state(self):
        from contextlib import redirect_stdout
        from io import StringIO

        from lurker_build.engine.cli import main
        from lurker_build.engine.verify import verify

        (self.temp / "ready").touch()
        original = self.center.start(["fedora"])
        self.release()
        (self.base / original / "hosts/fedora/state.json").unlink()
        with redirect_stdout(StringIO()):
            code = main(
                [
                    "retry",
                    "--config",
                    str(self.config),
                    "--repo",
                    str(self.repo),
                    "--commit",
                    "HEAD",
                    "--operation",
                    original,
                ]
            )
        self.assertEqual(code, 2)  # The fake SSH host declined the second build too.
        self.assertEqual(len(self.center.snapshot()["jobs"]), 2)
        retry = self.center.action(f"{original}:fedora", "retry")
        self.release()
        root = self.base / retry
        output = read_json(root / "plan.json")["output"]
        self.assertEqual(verify(root, output)["exit"], 2)
        results = read_json(root / "results.json")
        results["retry_of"] = "other:fedora"
        atomic_json(root / "results.json", results)
        with self.assertRaisesRegex(ValueError, "retry origin"):
            verify(root, output)

    def test_stale_configuration_and_invalid_requests_never_launch(self):
        old = self.center.snapshot()["config_version"]
        self.center.edit("edit", "fedora", {"port": 2222})
        with self.assertRaisesRegex(ValueError, "changed"):
            self.center.start(expected=old)
        for selection in ([], ["ubuntu"], ["debian", "debian"], "all"):
            with self.subTest(selection=selection), self.assertRaises((TypeError, ValueError)):
                self.center.start(selection)
        with self.assertRaisesRegex(ValueError, "Git revision"):
            self.center.start(revision="\n")
        with self.assertRaisesRegex(ValueError, "Invalid job action"):
            self.center.action("missing", "kill")
        self.assertFalse(self.base.exists())

    def test_invalid_revision_is_a_visible_error_without_git_output_or_dispatch(self):
        from lurker_build.common.source import coordinator_git

        with (
            patch("lurker_build.common.source.subprocess.run", wraps=subprocess.run) as git,
            self.assertRaisesRegex(ValueError, "Cannot resolve the Git revision"),
        ):
            self.center.start(revision="no-such-branch")
        self.assertTrue(git.call_args.kwargs["capture_output"])
        self.assertEqual(git.call_args.kwargs["stdin"], subprocess.DEVNULL)
        self.assertEqual(git.call_args.kwargs["env"]["GIT_TERMINAL_PROMPT"], "0")
        self.assertFalse((self.temp / "contacts").exists())
        self.assertFalse(self.center.snapshot()["jobs"])
        self.assertEqual(len(coordinator_git(self.repo, "rev-parse", "HEAD").strip()), 40)

    def test_scriptable_cli_and_api_share_live_jobs(self):
        import json
        from contextlib import redirect_stderr, redirect_stdout
        from io import StringIO

        from lurker_build.engine.cli import main

        def run(*args, expected=0):
            output, error = StringIO(), StringIO()
            with redirect_stdout(output), redirect_stderr(error):
                code = main([*args, "--config", str(self.config)])
            self.assertEqual(code, expected, error.getvalue())
            return output.getvalue().strip()

        self.assertEqual(run("jobs"), "No jobs yet.")
        operation = run("start", "--repo", str(self.repo), "--host", "fedora")
        job = operation + ":fedora"
        self.wait_for((self.temp / "contacts").exists)
        self.assertIn(job, run("jobs"))
        self.assertEqual(json.loads(run("jobs", "--json", "--host", "debian")), [])
        self.assertEqual(run("pause", job), operation)
        self.assertEqual(json.loads(run("jobs", "--json"))[0]["status"], "PAUSING")
        run("hosts", "remove", "fedora", expected=64)
        self.assertEqual(run("resume", job), operation)
        self.assertEqual(run("abort", job), operation)
        self.release()
        self.assertIn("ABORTED", run("jobs"))
        log = run("logs", job)
        self.assertIn("Aborted", log)
        self.assertNotIn("'operation':", log)
        self.assertNotIn('"operation":', log)
        self.assertEqual(run("logs", job, "--follow"), log)
        self.assertEqual(run("logs", "--list", job), "host.log")
        self.assertNotEqual(run("retry-job", job, "--repo", str(self.repo)), operation)
        self.release()
        self.assertEqual(self.center.snapshot()["jobs"][0]["retry_of"], job)
