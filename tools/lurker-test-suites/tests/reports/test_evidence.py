"""Check the public report boundary with inert host receipts."""

from hashlib import sha256
import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.suites.classification import CaseResult
from lurker_lab.suites.planning.catalog import key_for
from lurker_lab.suites.reports.evidence import case_files


def sample():
    key = key_for("debian", "S01")
    log = "logs/private.txt"
    bundle = SimpleNamespace(files={log: {"sha256": "b" * 64}})
    record = {"key": key, "evidence": [], "duration_ms": 17,
              "cleanup": "clean", "status": "FAIL", "started": "2026-01-01T00:00:00Z",
              "ended": "2026-01-01T00:00:01Z", "artifact_sha256": "c" * 64, "recipe_sha256": "d" * 64,
              "steps": [{"id": "installed-artifact-match", "status": "PASS", "exit": None, "duration_ms": 7,
                         "argv": ["do-not-copy"], "expected": True, "observed": True, "log": None},
                        {"id": "help-exit", "status": "FAIL", "exit": 1, "duration_ms": 10,
                         "argv": ["do-not-copy"], "expected": {"sensitive": "do-not-copy"},
                         "observed": "do-not-copy", "log": log}]}
    case = CaseResult(key, "FAIL", "assertion", "e" * 64, "help-exit", record)
    return bundle, case


class PublicEvidenceTests(unittest.TestCase):
    def test_log_and_data_exclude_private_inputs(self):
        bundle, case = sample()
        files = {}
        row = case_files(case, bundle, files)
        self.assertIsNone(row["diagnosis"])
        self.assertEqual(row["group"], "cli-options")
        self.assertEqual(set(files), {row["data"], row["log"]})
        self.assertTrue(all(b"do-not-copy" not in data for data in files.values()))
        self.assertIn(b"help-exit", files[row["log"]])
        data = json.loads(files[row["data"]])
        self.assertEqual(data["steps"][1]["source_log_sha256"], "b" * 64)
        self.assertEqual(data["steps"][1]["exit"], 1)
        self.assertIs(data["steps"][0]["observed"], True)
        self.assertEqual(data["images"], [])

    def test_private_command_errors_have_fixed_terms_and_match_the_failed_step(self):
        from lurker_lab.suites.reports.evidence import command_diagnosis
        case = SimpleNamespace(first_step="create-exit", observation={"evidence": ["evidence/test-create-terminal.json"]})
        record = {"protocol_valid": True, "error_terms": ["Permission denied", "cgdconfig"]}
        bundle = SimpleNamespace(json=lambda _: record)
        self.assertEqual(command_diagnosis(case, bundle, "test"), "The command reported Permission denied, cgdconfig.")
        for changed in (["arbitrary message"], ["cgdconfig", "cgdconfig"], [42], "Permission denied", None):
            with self.subTest(changed=changed):
                record["error_terms"] = changed
                self.assertIsNone(command_diagnosis(case, bundle, "test"))
        case.first_step = "create-response-ok"
        record["response"] = {"error_terms": ["VeraCrypt"]}
        self.assertIsNone(command_diagnosis(case, bundle, "test"))
        case.observation["evidence"].append("evidence/test-create-private-json.json")
        self.assertEqual(command_diagnosis(case, bundle, "test"), "The command reported VeraCrypt.")

    def test_cross_mode_error_requires_a_failed_open_and_fixed_terms(self):
        from lurker_lab.suites.reports.evidence import command_diagnosis
        step = "privileged-reopen-and-read"
        case = SimpleNamespace(first_step=step, observation={"evidence": [f"evidence/test-{step}-command-failure.json"]})
        record = dict(mode="privileged", exit=1, error_terms=["Permission denied"])
        bundle = SimpleNamespace(json=lambda _: record)
        self.assertEqual(command_diagnosis(case, bundle, "test"), "The command reported Permission denied.")
        for change in (dict(exit=0), dict(exit=True), dict(error_terms=["private command"])):
            self.assertIsNone(command_diagnosis(case, SimpleNamespace(json=lambda _: record | change), "test"))

    def test_busy_refusal_reports_the_observed_error_only_for_the_matching_command(self):
        from lurker_lab.suites.reports.evidence import command_diagnosis
        case = SimpleNamespace(first_step="busy-close-refused",
                               observation={"evidence": ["evidence/test-busy-close-terminal.json"]})
        record = dict(protocol_valid=True, exit=1, error_terms=["Permission denied"])
        bundle = SimpleNamespace(json=lambda _: record)
        self.assertEqual(command_diagnosis(case, bundle, "test"), "The command reported Permission denied.")
        record["protocol_valid"] = False
        self.assertIsNone(command_diagnosis(case, bundle, "test"))
        record["protocol_valid"] = True
        case.first_step = "other-close-refused"
        self.assertIsNone(command_diagnosis(case, bundle, "test"))

    def test_private_mount_diagnostics_omit_the_path_and_do_not_match_unmount(self):
        from lurker_lab.suites.interfaces.product_errors import error_terms
        from lurker_lab.suites.reports.evidence import command_diagnosis
        case = SimpleNamespace(first_step="create-exit", observation={"evidence": ["evidence/test-create-terminal.json"]})
        for message in ("LUKS worker failed to bind its private mount", "cryfs mount failed",
                        "cryptomator mount failed", "gocryptfs mount failed"):
            record = dict(protocol_valid=True, error_terms=error_terms((message + " on private-name").encode()))
            report = command_diagnosis(case, SimpleNamespace(json=lambda _: record), "test")
            self.assertIn(message, report.replace(", ", " "))
            self.assertNotIn("private-name", report)
        self.assertEqual(error_terms(b"cryfs unmount failed"), [])

    def test_openbsd_cryfs_reports_only_allowlisted_diagnostics_after_monitor_exit(self):
        from lurker_lab.suites.interfaces.product_errors import error_terms, valid_terms
        from lurker_lab.suites.reports.evidence import command_diagnosis
        case = SimpleNamespace(first_step="write-exit", observation={"evidence": ["evidence/test-write-terminal.json"]})
        prefix = "cryfs mount failed (supervisor exit status: 0). OpenBSD CryFS stage "
        for detail in ("basedirs, backend exit 1, errno 13", "fuse-main, backend exit 26, errno unavailable",
                       "unknown, backend signal 9, errno unavailable", "unknown, backend exit 0, errno unavailable",
                       "spawn, backend unavailable, errno 2"):
            data = f"private-name\r\nerror: {prefix}{detail}.\r\nsecret\r\n".encode()
            record = dict(protocol_valid=True, error_terms=error_terms(data))
            self.assertTrue(valid_terms(record["error_terms"]))
            report = command_diagnosis(case, SimpleNamespace(json=lambda _: record), "test")
            self.assertEqual(report, f"The command reported cryfs mount failed, OpenBSD CryFS stage {detail}.")
        for bad in ("private-name, backend exit 1, errno 13", "config, backend exit 256, errno 13",
                    "device, backend signal 128, errno 2", "basedirs, backend exit 1, errno 01",
                    "fuse, backend exit 0, errno 256", "fuse-main, backend exit 26, errno 13. secret"):
            self.assertEqual(error_terms(f"{prefix}{bad}.\r\n".encode()), ["cryfs mount failed"])
            self.assertFalse(valid_terms(["cryfs mount failed", f"OpenBSD CryFS stage {bad}"]))

    def test_auto_reopen_failure_reports_only_the_recognized_format_error(self):
        from lurker_lab.suites.interfaces.product_errors import error_terms
        from lurker_lab.suites.reports.evidence import command_diagnosis
        message = "Directory has no recognized encrypted-vault configuration"
        record = dict(status="protocol-error", protocol_valid=False, protocol_error="incomplete-prompt-sequence",
                      terminal_eof=True, retained=False, prompts=0, exit=1,
                      error_terms=error_terms(f"lurker: {message}.\r\nprivate-name".encode()))
        case = SimpleNamespace(first_step="append-terminal-protocol",
                               observation={"evidence": ["evidence/test-append-terminal.json"]})
        self.assertEqual(command_diagnosis(case, SimpleNamespace(json=lambda _: record), "test"),
                         f"The command exited with code 1 before the first reply. The command reported {message}.")

    def test_mount_error_belongs_to_the_failed_step_and_omits_private_text(self):
        from lurker_lab.suites.reports.evidence import storage_diagnosis
        record = {"problem": "[Errno 6] Device not configured: 'private-name'"}
        bundle = SimpleNamespace(json=lambda _: record)
        for phase in ("first", "write", "credential-open"):
            case = SimpleNamespace(first_step=phase + "-mount-identified",
                                   observation={"evidence": [f"evidence/test-{phase}-mount-error.json"]})
            self.assertEqual(storage_diagnosis(case, bundle, "test"),
                             "The mount check returned Device not configured (errno 6).")
        record["problem"] = "[Errno 27] private text"
        self.assertEqual(storage_diagnosis(case, bundle, "test"), "The mount check returned errno 27.")
        case.first_step = "verify-mount-identified"
        self.assertIsNone(storage_diagnosis(case, bundle, "test"))

    def test_early_exit_requires_a_closed_terminal_and_no_reply(self):
        from lurker_lab.suites.reports.evidence import command_diagnosis
        case = SimpleNamespace(first_step="create-terminal-protocol", observation={"evidence": ["evidence/test-create-terminal.json"]})
        record = dict(status="protocol-error", protocol_valid=False, protocol_error="incomplete-prompt-sequence",
                      terminal_eof=True, retained=False, prompts=0, exit=1)
        bundle = SimpleNamespace(json=lambda _: record)
        message = "The command exited with code 1 before the first reply."
        self.assertEqual(command_diagnosis(case, bundle, "test"), message)
        record["error_terms"] = ["private"]
        self.assertEqual(command_diagnosis(case, bundle, "test"), message)
        record["error_terms"] = ["anylinuxfs"]
        self.assertEqual(command_diagnosis(case, bundle, "test"), message + " The command reported anylinuxfs.")
        for change in (dict(exit=-1), dict(exit=True), dict(prompts=1), dict(retained=True), dict(terminal_eof=False)):
            with patch.dict(record, change):
                self.assertIsNone(command_diagnosis(case, bundle, "test"))

    def test_authorization_text_is_not_proof_that_a_password_was_requested(self):
        from lurker_lab.suites.reports.evidence import command_diagnosis
        case = SimpleNamespace(first_step="refuse-terminal-protocol", observation={"evidence": ["evidence/test-refuse-terminal.json"]})
        record = dict(status="protocol-error", protocol_valid=False, protocol_error="authorization-prompt",
                      terminal_eof=True, retained=False, prompts=0, exit=1, error_terms=["sudo:", "a password is required"])
        bundle = SimpleNamespace(json=lambda _: record)
        message = command_diagnosis(case, bundle, "test")
        self.assertIn("detected authorization text", message)
        self.assertIn("a password is required", message)
        record["prompts"] = 1
        self.assertIsNone(command_diagnosis(case, bundle, "test"))

    def test_failed_format_requires_proof_of_formatter_exit(self):
        from lurker_lab.suites.reports.evidence import command_diagnosis
        case = SimpleNamespace(first_step="create-completed", observation={"evidence": ["evidence/test-create-terminal.json"]})
        processes = {"format": {"original_absent": True}}
        lease = dict(required=True, complete=True, observation=dict(processes=processes))
        record = dict(status="protocol-error", protocol_valid=False, protocol_error="incomplete-prompt-sequence",
                      terminal_eof=True, retained=False, prompts=2, exit=1, lease_retirement=lease,
                      loop_proof_processes=[], error_terms=["Permission denied"])
        bundle = SimpleNamespace(json=lambda _: record)
        message = "The command exited with code 1 after two replies. The command reported Permission denied."
        self.assertEqual(command_diagnosis(case, bundle, "test"), message)
        for change in (dict(lease_retirement=None), dict(lease_retirement=lease | dict(complete=False)),
                       dict(loop_proof_processes=[{}]), dict(retained=True), dict(exit=0), dict(prompts=3)):
            with patch.dict(record, change):
                self.assertIsNone(command_diagnosis(case, bundle, "test"))
        processes["format"]["original_absent"] = False
        self.assertIsNone(command_diagnosis(case, bundle, "test"))

    def test_only_fixed_file_diagnostics_can_enter_a_report(self):
        from lurker_lab.suites.reports.evidence import file_diagnosis
        case = SimpleNamespace(first_step="encrypt-exit", observation={"evidence": [
            "evidence/test-encrypt-terminal.json", "evidence/test-packet-types.json"]})
        bundle = SimpleNamespace(json=lambda _: {"diagnostics": {"cms-library": True, "private": "never publish"}})
        self.assertEqual(file_diagnosis(case, bundle, "test"), "Lurker could not find a matching OpenSSL library.")
        bundle.json = lambda _: {"diagnostics": {"cms-library": "private"}}
        self.assertIsNone(file_diagnosis(case, bundle, "test"))
        case.first_step = "unverified-metadata"
        bundle.json = lambda _: ["pubkey enc", "private"]
        self.assertIsNone(file_diagnosis(case, bundle, "test"))
        bundle.json = lambda _: ["pubkey enc", "other"]
        self.assertEqual(file_diagnosis(case, bundle, "test"), "GnuPG packet types (pubkey enc, other).")

    def test_prompt_order_uses_only_confirmed_flags_from_the_case(self):
        from lurker_lab.suites.reports.evidence import file_diagnosis
        names = [f"evidence/test-{action}-prompt-order-terminal.json" for action in ("encrypt", "decrypt")]
        case = SimpleNamespace(first_step="refuse-before-prompt", observation={"evidence": names})
        records = {name: {"status": "completed", "protocol_valid": True, "diagnostics": {"prompt": True}}
                   for name in names}
        bundle = SimpleNamespace(json=records.__getitem__)
        self.assertTrue(file_diagnosis(case, bundle, "test").endswith("(encrypt, decrypt)."))
        records[names[0]]["diagnostics"]["prompt"] = "private"
        self.assertTrue(file_diagnosis(case, bundle, "test").endswith("(decrypt)."))
        records[names[1]]["protocol_valid"] = False
        self.assertIsNone(file_diagnosis(case, bundle, "test"))

    def test_access_diagnosis_reports_only_successful_open_modes(self):
        from lurker_lab.suites.reports.evidence import access_diagnosis
        for step, label in (("directory-unrelated-access-denied", "directory-unrelated-observation"),
                            ("bsd-unrelated-access-denied", "bsd-unrelated-access-observation"),
                            ("unrelated-access-denied", "unrelated-credentials")):
            case = SimpleNamespace(first_step=step, observation={"evidence": [f"evidence/test-{label}.json"]})
            results = {"open-page-read": 0, "open-page-write": 0, "private-name": 0}
            bundle = SimpleNamespace(json=lambda _: {"observed": {"observations": results}})
            self.assertEqual(access_diagnosis(case, bundle, "test"),
                             "The access check opened the test file for reading and writing.")
            results["open-page-read"] = 13
            self.assertEqual(access_diagnosis(case, bundle, "test"), "The access check opened the test file for writing.")
            results["open-page-write"] = False
            self.assertIsNone(access_diagnosis(case, bundle, "test"))

    def test_busy_directory_does_not_imply_successful_cleanup(self):
        from lurker_lab.suites.reports.evidence import directory_diagnosis
        record = {"session_preserved": True}
        bundle = SimpleNamespace(json=lambda _: record)
        receipt = {"evidence": ["evidence/test-fault-busy.json"], "cleanup": "retained"}
        case = SimpleNamespace(first_step="fault-session-removed", observation=receipt)
        self.assertTrue(directory_diagnosis(case, bundle, "test").endswith("It kept the session."))
        receipt["cleanup"] = "clean"
        self.assertIn("verified release", directory_diagnosis(case, bundle, "test"))
        record["session_preserved"] = "private"
        self.assertIsNone(directory_diagnosis(case, bundle, "test"))

    def test_worker_loss_reports_the_cli_refusal_without_copying_the_log(self):
        from lurker_lab.suites.reports.evidence import storage_diagnosis
        step = dict(id="fault-close-reported", log="logs/test-fault-close-cli.txt", exit=1)
        case = SimpleNamespace(first_step="fault-session-removed", observation={"evidence": [], "steps": [step]})
        bundle = SimpleNamespace(read=lambda _: b"private\nManaged folder control could not be verified; preserve its session.\n")
        self.assertEqual(storage_diagnosis(case, bundle, "test"),
                         "The CLI could not verify control of the folder and asked to keep the session.")
        step["log"] = "logs/other.txt"
        self.assertIsNone(storage_diagnosis(case, bundle, "test"))

    def test_session_path_error_requires_the_auxiliary_mount_for_this_phase(self):
        from lurker_lab.suites.reports.evidence import storage_diagnosis
        case = SimpleNamespace(first_step="write-original-ntfs-mount",
                               observation={"evidence": ["evidence/test-write-mounted-incorrect-session-path.json"]})
        volume = {"reported_mountpoint": "/private", "auxiliary": "/private", "mountpoint": "/requested"}
        bundle = SimpleNamespace(json=lambda _: volume)
        self.assertEqual(storage_diagnosis(case, bundle, "test"),
                         "The CLI listed the VeraCrypt auxiliary mount instead of the requested mount.")
        volume["reported_mountpoint"] = volume["mountpoint"]
        self.assertIsNone(storage_diagnosis(case, bundle, "test"))

    def test_rename_failure_uses_only_the_failed_operation(self):
        from lurker_lab.suites.reports.evidence import rename_diagnosis
        action = {"status": "FAIL", "id": "rename-file", "errno": 2}
        receipt = {"actions": [action]}
        case = SimpleNamespace(first_step="namespace-rename-file", observation={"evidence": []})

        def report(label, record, version=4):
            case.observation["evidence"] = [f"evidence/test-{label}.json"]
            return rename_diagnosis(case, SimpleNamespace(json=lambda _: record), "test", presentation_version=version)

        self.assertEqual(report("mounted-namespace-observation", {"receipt": receipt}),
                         "The rename check returned errno 2.")
        del action["errno"]
        action["observation"] = {"bytes_match": True, "before_rename": {"mtime_ns": 42},
                                 "after_rename": {"mtime_ns": 19}, "name": "private-name"}
        self.assertEqual(report("guardian-namespace", receipt),
                         "The file contents matched after rename. The modification time changed.")
        action["observation"]["bytes_match"] = False
        self.assertIsNone(report("guardian-namespace", receipt))
        action.update(id="move-file-between-parents", observation={"operation": "read-renamed-file",
                      "rename_completed": True, "old_name_absent": True, "native_errno": 2})
        self.assertIsNone(report("namespace-payload-observation", {"receipt": receipt}))
        case.first_step = "namespace-payload-move-file-between-parents"
        self.assertEqual(report("namespace-payload-observation", {"receipt": receipt}, version=3),
                         "Rename succeeded. Reading the new name returned errno 2.")
        self.assertEqual(report("namespace-payload-observation", {"receipt": receipt}),
                         "Rename succeeded. The destination check returned errno 2.")
        action["observation"]["operation"] = "stat-held-file"
        self.assertEqual(report("namespace-payload-observation", {"receipt": receipt}, version=3),
                         "Rename succeeded. fstat on the open file returned errno 2.")
        action["observation"]["native_errno"] = "private-name"
        self.assertIsNone(report("namespace-payload-observation", {"receipt": receipt}))

    def test_openbsd_rename_preserves_the_failure_and_archived_diagnosis(self):
        original = "Rename succeeded. fstat on the open file returned errno 2."
        for route, label, archived in (
            ("V01/softraid/ntfs/inner/file", "mounted-namespace-observation", original),
            ("V01/veracrypt/exfat/inner/file", "veracrypt-namespace", None),
            ("V02/cryfs/ntfs/backing/file-backed-dir", "namespace-payload-observation", original),
        ):
            with self.subTest(label=label):
                bundle, sample_case = sample()
                receipt = sample_case.observation
                folder = route.startswith("V02/")
                key = f"openbsd/{route}/mixed/cli/passphrase/{'none' if folder else 'aes'}/default"
                step = "namespace-payload-rename-file" if folder else "namespace-rename-file"
                receipt["key"] = key
                receipt["steps"][-1]["id"] = step
                receipt["evidence"] = [f"evidence/{sha256(key.encode()).hexdigest()}-{label}.json"]
                case = CaseResult(key, "FAIL", "assertion", "e" * 64, step, receipt)
                action = dict(id="rename-file", status="FAIL", observation=dict(
                    operation="stat-held-file", rename_completed=True, old_name_absent=True, native_errno=2))
                record = {"actions": [action]}
                bundle.json = lambda _: record if label == "veracrypt-namespace" else {"receipt": record}
                self.assertIsNone(case_files(case, bundle, {}, presentation_version=2)["diagnosis"])
                self.assertEqual(case_files(case, bundle, {}, presentation_version=3)["diagnosis"], archived)
                files = {}
                row = case_files(case, bundle, files)
                self.assertEqual((row["status"], row["first_step"]), ("FAIL", step))
                self.assertEqual(row["diagnosis"], "The rename and destination read succeeded. "
                                 "fstat on the original file descriptor returned errno 2.")
                self.assertIn(row["diagnosis"].encode(), files[row["log"]])
                self.assertEqual(json.loads(files[row["data"]])["diagnosis"], row["diagnosis"])

    def test_destination_failure_only_names_a_recognized_read_stage(self):
        from lurker_lab.suites.reports.evidence import rename_diagnosis
        case = SimpleNamespace(first_step="namespace-payload-move-file-between-parents",
                               observation={"evidence": ["evidence/test-namespace-payload-observation.json"]})
        observation = dict(operation="read-renamed-file", rename_completed=True, old_name_absent=True, native_errno=2)
        action = dict(id="move-file-between-parents", status="FAIL", observation=observation)
        bundle = SimpleNamespace(json=lambda _: {"receipt": {"actions": [action]}})
        for stage, expected in (
            ("lookup", "Looking up the new name"), ("open", "Opening the destination"),
            ("fstat-opened", "fstat on the newly opened destination"), ("pread", "pread on the destination"),
            ("stat-after-read", "Checking the new name after reading"),
            ("fstat-after-read", "fstat on the destination descriptor after reading"),
            ("close", "Closing the destination descriptor"),
            ("private-path", "The destination check"), ([], "The destination check"),
        ):
            with self.subTest(stage=stage):
                observation["read_stage"] = stage
                self.assertEqual(rename_diagnosis(case, bundle, "test"),
                                 f"Rename succeeded. {expected} returned errno 2.")

    def test_directory_failure_requires_the_matching_evidence_and_safe_values(self):
        from lurker_lab.suites.reports.evidence import directory_diagnosis
        labels = ["evidence/test-fault-sqlite-commit.json", "evidence/test-fault-sqlite-readback.json",
                  "evidence/test-retired-session.json"]
        data = [{"sizes": {"profile.sqlite-shm": 32768}}, {"profile.sqlite-shm": 0},
                {"processes": 0, "mounted": False}]
        bundle = SimpleNamespace(json=dict(zip(labels, data)).__getitem__)
        error = {"sqlite": "SQLITE_CANTOPEN"}
        case = SimpleNamespace(first_step="database-integrity", observation={"evidence": labels, "steps": [{"observed": error}]})
        self.assertIn("32768 bytes at commit and 0 bytes", directory_diagnosis(case, bundle, "test"))
        data[1]["profile.sqlite-shm"] = "private"
        self.assertEqual(directory_diagnosis(case, bundle, "test"), "SQLite reported SQLITE_CANTOPEN after the vault reopened.")
        error["sqlite"] = "private"
        self.assertIsNone(directory_diagnosis(case, bundle, "test"))
        case.first_step = "wrong-native-resources-absent"
        self.assertIn("removed the session", directory_diagnosis(case, bundle, "test"))
        data[2]["processes"] = 1
        self.assertIsNone(directory_diagnosis(case, bundle, "test"))

    def test_unavailable_case_has_no_manufactured_evidence(self):
        key = key_for("debian", "S01")
        files = {}
        row = case_files(CaseResult(key, "NOT RUN", "AWAITING_RECEIPT"), None, files)
        self.assertFalse(files)
        self.assertEqual((row["log"], row["data"], row["images"]), (None, None, []))
