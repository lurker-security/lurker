from pathlib import Path
import tempfile
from threading import Event
import unittest
from unittest.mock import patch

from lurker_build.engine import coordinator
from lurker_build.engine.pipeline import package_name, recipes
from lurker_build.engine.plan import reuse_packages
from lurker_build.engine.report import publish
from lurker_build.engine.verify import verify
from lurker_build.common.inventory import HOST_IDS, load_site
from lurker_build.common.packages import target
from lurker_build.common.records import atomic_json, read_json, sha256_file
from lurker_build.common.source import private_directory


class BuildVerificationTests(unittest.TestCase):
    def test_offline_replay_and_relocation(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        root = directory / "operation"
        output = directory / "packages"
        plan = dict(schema=1, operation=root.name, product={"commit": "a" * 40}, tools={}, version="1.2.3",
                    lockfile_sha256="b" * 64, output=str(output))
        items = {}
        for name in HOST_IDS:
            path = output / package_name(name)
            path.parent.mkdir(parents=True)
            path.write_bytes(b"test")
            package = target(name) | dict(path=package_name(name), version=plan["version"], product_commit="a" * 40,
                                          bytes=4, sha256=sha256_file(path))
            stages = []
            folder = private_directory(root / "hosts" / name)
            for key, recipe in recipes(name, plan["version"]).items():
                label = "native-build-exit" if key == "B04" else "native-package-exit"
                log = "logs/" + label + ".txt"
                (folder / "logs").mkdir(parents=True, exist_ok=True)
                (folder / log).write_bytes(b"log")
                stages.append(dict(stage=key, status="PASS", commands=[dict(label=label, log=log)],
                                   logs=[dict(path=log, bytes=3, sha256=sha256_file(folder / log))],
                                   checks=[check | dict(status="PASS", observed=check["expected"])
                                           for check in recipe["assertions"]]))
            artifact = "b04-staged.dmg" if name == "macos" else path.name.replace("lurker", "b05-candidate")
            items[name] = dict(host=name, operation=root.name, status="PASS", package=package, stages=stages,
                               retained=[], lock_retained=False, artifact="evidence/" + artifact)
            for file in ("collected.json", "terminal.json"):
                atomic_json(folder / file, items[name])
        site = load_site(Path(__file__).resolve().parents[1] / "tests/fixtures/local-site.toml")
        plan["hosts"] = {name: vars(host) for name, host in site.hosts.items()}
        plan["deadline"] = "2099-01-01T00:00:00Z"
        atomic_json(root / "plan.json", plan)
        atomic_json(root / "plan-sha256.json", {"sha256": sha256_file(root / "plan.json")})
        manifest = output / "manifest.json"
        pending = ["archlinux", "debian", "ubuntu"]
        for name in pending:
            (root / "hosts" / name / "collected.json").unlink()
        published = Event()

        def dispatch(root, plan, host, identity):
            if host.id == pending[0] and not published.wait(3):
                raise AssertionError("completed targets waited for the first host")
            item = items[host.id]
            atomic_json(root / "hosts" / host.id / "collected.json", item)
            return item

        def write(path, value):
            atomic_json(path, value)
            if path == manifest and set(value["packages"]) == set(HOST_IDS) - {pending[0]}:
                published.set()

        with (patch.object(coordinator, "contacts", return_value=(pending, lambda *a, **kw: (None, None))),
              patch.object(coordinator, "dispatch", dispatch), patch.object(coordinator, "atomic_json", write)):
            self.assertEqual(coordinator.coordinate(root, plan, site), items)
        self.assertTrue(published.is_set())
        manifest.unlink()
        # Interrupt between local collection and publication. No new launch is permitted.
        with patch.object(coordinator, "SSH", side_effect=AssertionError):
            for _ in range(2):
                self.assertEqual(coordinator.coordinate(root, plan, site, collecting=True), items)
                self.assertEqual(read_json(manifest)["packages"], {k: v["package"] for k, v in items.items()})
        publish(root, plan, items)
        self.check_retry(root, site, plan, items)
        moved = output.rename(directory / "elsewhere")
        clean = verify(root, moved)
        self.assertEqual(clean["exit"], 0)
        self.assertEqual(clean["hosts"]["debian"]["verification"], "PASS")
        (moved / package_name("debian")).write_bytes(b"oops")
        audit = verify(root, moved)
        self.assertEqual(audit["exit"], 2)
        self.assertEqual(audit["hosts"]["debian"]["status"], "ERROR")
        self.assertEqual(audit["hosts"]["debian"]["build_status"], "PASS")
        self.assertEqual(audit["hosts"]["debian"]["verification"], "ERROR")
        self.assertIn("relocated package", audit["hosts"]["debian"]["verification_error"])
        (root / "report.html").write_text("changed")
        with self.assertRaisesRegex(ValueError, "replay"):
            verify(root, moved)

    def check_retry(self, original, site, plan, items):
        failed = dict(items, fedora=dict(host="fedora", operation=original.name, status="FAIL", stages=[]))
        for file in ("terminal.json", "collected.json"):
            atomic_json(original / "hosts/fedora" / file, failed["fedora"])
        publish(original, plan, failed)
        root = original.parent / "retry"
        output = original.parent / "retry-output"
        with patch("lurker_build.engine.plan.read_plan", return_value=plan | {"controls": []}):
            reused = reuse_packages(original, root, output, plan["version"])
        retry = plan | {"operation": root.name, "output": str(output), "reused": reused,
                        "product": {"commit": "c" * 40}}
        self.assertEqual(set(reused), set(HOST_IDS) - {"fedora"})
        failed_again = failed["fedora"] | {"operation": root.name}
        with (patch.object(coordinator, "contacts", return_value=(["fedora"], lambda *a, **kw: (None, None))) as probe,
              patch.object(coordinator, "dispatch", return_value=failed_again) as launch):
            results = coordinator.coordinate(root, retry, site)
        self.assertEqual(list(probe.call_args.args[1]), ["fedora"])
        launch.assert_called_once()
        self.assertEqual(results["debian"], items["debian"])
        atomic_json(root / "plan.json", retry)
        atomic_json(root / "plan-sha256.json", {"sha256": sha256_file(root / "plan.json")})
        self.assertEqual(publish(root, retry, results), 1)
        self.assertEqual(verify(root, output)["hosts"]["debian"]["status"], "PASS")
        manifest = read_json(output / "manifest.json")
        self.assertEqual(manifest["build"], root.name)
        self.assertEqual(manifest["origins"], {name: original.name for name in reused})
        progress = root / "hosts/fedora/progress.json"
        with patch("lurker_build.engine.plan.read_plan", return_value=retry | {"controls": []}):
            atomic_json(progress, {"intent": True, "observation": "running"})
            with self.assertRaisesRegex(ValueError, "collect the outstanding Build"):
                reuse_packages(root, root.parent / "unsafe", root.parent / "unsafe-out", retry["version"])
            atomic_json(progress, {"intent": True, "observation": "stopped"})
            origins = reuse_packages(root, root.parent / "next", root.parent / "next-out", retry["version"])
            self.assertEqual(origins, reused)
        for file in ("terminal.json", "collected.json"):
            atomic_json(original / "hosts/fedora" / file, items["fedora"])
        publish(original, plan, items)
