import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from lurker_env.common.records import atomic_json, read_json, sha256_file
from lurker_env.environment.freebsd_guardian import (
    GUARDIAN_INPUTS,
    ROLE,
    recover_completed_output,
    release_inputs,
)


class FreeBSDGuardianRecoveryTests(unittest.TestCase):
    def fixture(self, root):
        operation = "20261207T003914Z-46870c06"
        directory = root / "cache/recipe"
        output = directory / "outputs" / operation
        kernel = directory / "kernels" / operation
        work = root / "work"
        job = root / "environment" / operation
        for path in (output, kernel / "headers", work, job):
            path.mkdir(parents=True)
        (output / "lklfuse").write_bytes(b"native guardian")
        (output / "COPYING").write_bytes(b"license")
        sources = {}
        for name in (*GUARDIAN_INPUTS, "linux.tar.gz"):
            path = output / "sources" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(name)
            sources["sources/" + name] = sha256_file(path)
        headers = {name: sources["sources/" + name] for name in GUARDIAN_INPUTS}
        release = release_inputs() | {"source_sha256": sources["sources/linux.tar.gz"], "port_patches": []}
        inputs = {"files": {"lurker/" + name: digest for name, digest in headers.items()}, "context": {ROLE: release}}
        proof = {"operation": operation, "fingerprint": "recipe", "inputs": inputs,
                 "source": {"commit": "product", "tree": "tree"}}
        manifest = release | {"guardian_inputs": headers, "binary_sha256": sha256_file(output / "lklfuse"),
                              "copying_sha256": sha256_file(output / "COPYING"), "sources": sources}
        atomic_json(output / "host-tool.json", manifest)
        (kernel / "lkl.o").write_bytes(b"kernel object")
        (kernel / "headers/api.h").write_bytes(b"kernel header")
        receipt = {"base_manifest_sha256": sha256_file(output / "host-tool.json"),
                   "base_binary_sha256": sha256_file(output / "lklfuse"), "compiler_sha256": "compiler",
                   "configuration_sha256": "config", "compiled_files": {
                       name: sha256_file(kernel / name) for name in ("lkl.o", "headers/api.h")}}
        atomic_json(kernel / "kernel-inputs.json", receipt)
        atomic_json(output / "kernel-inputs.json", receipt)
        request = {"operation": operation, "action": "apply", "token": "token", "tools_sha256": "tools",
                   "tools_commit": "original-suite", "source": proof["source"], "identity": {"system": "FreeBSD"}}
        temporary = work / "request.json"
        atomic_json(temporary, request)
        digest = sha256_file(temporary)
        temporary.rename(work / (digest + ".json"))
        atomic_json(job / "claim.json", {"request_sha256": digest, "token": "token", "tools_sha256": "tools",
                                        "module": "lurker_env.environment.worker"})
        atomic_json(job / "terminal.json", {"status": "failed", "lock_retained": True})
        atomic_json(job / "worker.json", {"pid": 100, "signature": "original"})
        atomic_json(job / "freebsd-guardian-inputs.json", proof)
        for name, destination, source in (("build-freebsd-guardian", output, proof),
                                          ("audit-freebsd-guardian-kernel", kernel, {"fingerprint": "recipe"})):
            log = job / (name + ".log")
            log.write_bytes(b"native build completed")
            atomic_json(job / (name + ".json"), {"id": name, "status": "ready", "exit": 0, "owner": os.getuid(),
                        "argv": ["python3", "builder.py", "--output", str(destination)], "source": source,
                        "log_sha256": sha256_file(log)})
        return directory, {"work_root": str(work), "setup_root": str(job.parent)}, inputs, output, kernel, job

    def test_adoption_retains_original_producer_and_native_audit(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory, roots, inputs, output, _, job = self.fixture(Path(temporary))
            terminal = (job / "terminal.json").read_bytes()
            with patch("lurker_env.environment.freebsd_guardian.live_identity", return_value=False), \
                 patch("lurker_env.environment.freebsd_guardian.marker", return_value=True):
                recovered, proof = recover_completed_output(directory, roots, "recipe", inputs, {})
            self.assertEqual(recovered, output)
            self.assertEqual(proof["tools_commit"], "original-suite")
            self.assertEqual(proof["build"]["source"]["source"]["commit"], "product")
            self.assertEqual(proof["audit"]["status"], "ready")
            self.assertEqual(read_json(directory / "selected-output.json")["operation"], output.name)
            self.assertEqual(terminal, (job / "terminal.json").read_bytes())

    def test_changed_artifacts_or_live_producer_cannot_be_adopted(self):
        for mutation in ("log", "object", "header", "binary", "live", "request", "step"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as temporary:
                directory, roots, inputs, output, kernel, job = self.fixture(Path(temporary))
                if mutation in ("object", "header", "binary", "log"):
                    target = {"object": kernel / "lkl.o", "header": kernel / "headers/api.h",
                              "binary": output / "lklfuse", "log": job / "build-freebsd-guardian.log"}[mutation]
                    target.write_bytes(b"changed")
                elif mutation == "request":
                    claim = read_json(job / "claim.json")
                    (Path(roots["work_root"]) / (claim["request_sha256"] + ".json")).write_bytes(b"changed")
                elif mutation == "step":
                    path = job / "audit-freebsd-guardian-kernel.json"
                    atomic_json(path, read_json(path) | {"exit": 1})
                with patch("lurker_env.environment.freebsd_guardian.live_identity", return_value=mutation == "live"), \
                     patch("lurker_env.environment.freebsd_guardian.marker", return_value=True):
                    with self.assertRaises(ValueError):
                        recover_completed_output(directory, roots, "recipe", inputs, {})
                self.assertFalse((directory / "selected-output.json").exists())
                self.assertFalse((output / "lab-inputs.json").exists())

    def test_incomplete_native_audit_stays_preserved_without_selection(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory, roots, inputs, output, _, job = self.fixture(Path(temporary))
            (job / "audit-freebsd-guardian-kernel.json").unlink()
            self.assertIsNone(recover_completed_output(directory, roots, "recipe", inputs, {}))
            self.assertTrue(output.exists())
            self.assertFalse((directory / "selected-output.json").exists())


if __name__ == "__main__":
    unittest.main()
