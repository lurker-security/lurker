from pathlib import Path
import tempfile
import unittest

from lurker_lab.build.pipeline import package_name, recipes
from lurker_lab.build.report import publish
from lurker_lab.build.verify import verify
from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.common.packages import target
from lurker_lab.common.records import atomic_json, sha256_file


class BuildVerificationTests(unittest.TestCase):
    def test_offline_replay_and_relocation(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        root = directory / "operation"
        output = directory / "packages"
        plan = dict(schema=1, operation=root.name, product={"commit": "a" * 40}, tools={}, version="1.2.3",
                    lockfile_sha256="b" * 64, output=str(output))
        atomic_json(root / "plan.json", plan)
        atomic_json(root / "plan-sha256.json", {"sha256": sha256_file(root / "plan.json")})
        items = {}
        for name in HOST_IDS:
            path = output / package_name(name)
            path.parent.mkdir(parents=True)
            path.write_bytes(b"test")
            package = target(name) | dict(path=package_name(name), version=plan["version"], product_commit="a" * 40,
                                          bytes=4, sha256=sha256_file(path))
            stages = []
            folder = root / "hosts" / name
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
        publish(root, plan, items)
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
