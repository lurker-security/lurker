import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock

from lurker_lab.suites.packages.gentoo_desktop_recovery import CHECK, ROOT_MUTATE, refused_desktop, restore_desktop
from lurker_lab.suites.packages.gentoo_recovery import PROBE, case_path, failed_preparation


class PreparationRecovery(unittest.TestCase):
    def test_only_verified_early_failure_qualifies(self):
        compile(PROBE, "gentoo-preparation-probe", "exec")
        key = "gentoo/B05/none/none/none/none/mixed/none/none/none/default"
        plan = {"plan": [dict(id="B05", host="gentoo", key=key)]}
        sha = "1" * 64
        transaction = hashlib.sha256((sha + "/" + key).encode()).hexdigest()[:32]
        prefix = "evidence/" + case_path(key).split("/")[-1].removesuffix(".json") + "-"
        command = dict(exit=1, status="completed", retained=False, process={"pid": 1234},
                       argv=["/usr/bin/sudo", "-n", "/usr/bin/python3.14"])
        data = {
            "initial-installation": dict(query="", query_exit=0, audit="", audit_exit=0, conflicts=[]),
            "package-prepare-command": command,
            "initial-package-query-command": {}, "initial-package-audit-command": {},
            "package-prepare-observation": dict(schema=1, uncertain=True,
                error="[Errno 2] No such file or directory: '/etc/machine-id'"),
            "retained-resources": {"resources": [
                dict(kind="native-package-state", action="prepare", transaction=transaction, reason="protocol")]}}
        bundle = Mock(files={prefix + name + ".json" for name in data})
        bundle.json.side_effect = lambda path: data[path[len(prefix):-5]]
        self.assertEqual(failed_preparation(bundle, plan, sha)[1:3], (transaction, 1234))
        for change in (dict(status="running"), dict(retained=True), dict(exit=0)):
            data["package-prepare-command"] = command | change
            with self.assertRaises(ValueError):
                failed_preparation(bundle, plan, sha)
        data["package-prepare-command"] = command
        bundle.files.add(prefix + "package-install-command.json")
        with self.assertRaises(ValueError):
            failed_preparation(bundle, plan, sha)


class InstallationRecovery(unittest.TestCase):
    def test_installer_must_have_finished_once_before_restore(self):
        from lurker_lab.common.records import json_bytes
        from lurker_lab.suites.packages.gentoo_recovery import restore_installation
        from lurker_lab.suites.packages.gentoo_reconcile import ROOT_RECONCILE

        compile(ROOT_RECONCILE, "gentoo-install-reconciliation", "exec")
        transport = Mock()
        tx, artifact = "a" * 32, "1" * 64
        proof = dict(status="PASS", transaction=tx, original_action="install",
                     reconciliation=hashlib.sha256((tx + "/B05/reconcile").encode()).hexdigest()[:32],
                     native_command_repeated=False, original_observer_failure_preserved=True, terminal_record_saved=True)
        restored = dict(action="restore", transaction=tx, attempt=hashlib.sha256((tx + "/B05/recovery").encode()).hexdigest()[:32],
                        stage="restored", sha256=artifact, initial_restored=True, candidate_processes=[], exit=0)
        for change in ({"native_command_repeated": True}, {"original_action": "reinstall"}, {"transaction": "0" * 32},
                       {"terminal_record_saved": False}, {"status": "FAIL"}, {}):
            with self.subTest(change=change):
                transport.reset_mock()
                transport.run.side_effect = [subprocess.CompletedProcess([], 0, json_bytes(item), b"")
                                             for item in (proof | change, restored)]
                inputs = (transport, {}, "/usr/bin/sudo", "/usr/bin/python3.14", tx, artifact)
                if change:
                    with self.assertRaises(ValueError):
                        restore_installation(*inputs)
                    transport.run.assert_called_once()
                else:
                    self.assertTrue(restore_installation(*inputs)["restored"])
                    self.assertEqual([c.args[0][-1] for c in transport.run.call_args_list], [ROOT_RECONCILE, ROOT_MUTATE])


class DesktopRecovery(unittest.TestCase):
    def test_workspace_probe_requires_absent_target_and_closed_observer(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            home, watch = root / 'display/home', root / 'helper-execution'
            (root / 'display').mkdir(mode=0o700)
            home.mkdir(mode=0o700)
            watch.mkdir(mode=0o700)
            pid = 99999999
            (watch / 'eventual.json').write_text(json.dumps(dict(process=dict(pid=pid), controls_reaped=True, exit=1)))
            (watch / 'refused.json').write_text(json.dumps(dict(state='refused', resources_closed=True,
                    error_type='OSError', failure_site=dict(function='watch', line=6))))

            def probe():
                return subprocess.run([sys.executable, '-I', '-S', '-B', '-c', CHECK],
                        input=json.dumps([str(root), pid, [pid]]), capture_output=True, text=True)

            self.assertEqual(probe().returncode, 0)
            for path in (watch / 'ready.json', home / 'unexpected', root / 'negative-target'):
                path.touch()
                self.assertNotEqual(probe().returncode, 0)
                path.unlink()
            fonts = home / '.cache/fontconfig'
            fonts.mkdir(parents=True)
            cache = fonts / ('a' * 32 + '-le64.cache-9')
            cache.write_bytes(b'font cache')
            (fonts / 'ba17c59a-f486-46b8-8bcc-01156d1c9ebb-le64.cache-8').touch()
            link = fonts / ('b' * 32 + '-le64.cache-8')
            link.symlink_to('missing-cache')
            (watch / 'launch.json').touch()
            self.assertEqual(json.loads(probe().stdout)[2], 1)
            self.assertTrue(link.is_symlink())
            (fonts / 'unexpected').touch()
            self.assertNotEqual(probe().returncode, 0)
            (fonts / 'unexpected').unlink()
            (watch / 'launch.json').touch()
            (watch / 'ready.json').write_text(json.dumps(dict(state='ready', guardian=dict(pid=27),
                    observer=dict(pid=pid, boot='boot'))))
            self.assertNotEqual(probe().returncode, 0)
            (watch / 'before.json').write_text(json.dumps(dict(process=dict(pid=pid-1, ppid=27, boot='boot'))))
            self.assertEqual(probe().returncode, 0)
            (watch / 'after.json').touch()
            self.assertNotEqual(probe().returncode, 0)
            (watch / 'after.json').unlink()
            (watch / 'eventual.json').unlink()
            self.assertNotEqual(probe().returncode, 0)

    def test_live_evidence_cannot_trigger_package_mutation(self):
        transport = Mock()
        transport.run.side_effect = ValueError('outstanding process')
        with self.assertRaises(ValueError):
            restore_desktop(transport, {}, 'sudo', 'python', 'a' * 32, '1' * 64, [])
        self.assertEqual(transport.run.call_count, 1)
        self.assertEqual(transport.run.call_args.args[0][-1], CHECK)

    def test_only_the_admitted_portage_transaction_can_restore(self):
        transport = Mock()
        transaction, artifact = 'a' * 32, '1' * 64
        attempt = hashlib.sha256((transaction + '/S07/recovery').encode()).hexdigest()[:32]
        clean = dict(action='restore', stage='restored', attempt=attempt, transaction=transaction, sha256=artifact,
                     exit=0, candidate_processes=[], initial_restored=True)

        def run(change):
            transport.run.side_effect = [
                Mock(stdout=b'["OSError", {"function":"watch","line":6}, 0]', stderr=b''),
                Mock(stdout=json.dumps(clean | change).encode(), stderr=b'')]
            return restore_desktop(transport, {}, 'sudo', 'python', transaction, artifact, [])

        self.assertTrue(run({})['restored'])
        self.assertEqual(transport.run.call_args.args[0][-1], ROOT_MUTATE)
        for change in (dict(transaction='other'), dict(candidate_processes=[1]), dict(attempt='wrong'),
                       dict(initial_restored=False), dict(sha256='2' * 64), dict(exit=1)):
            with self.assertRaises(ValueError):
                run(change)
        with self.assertRaises(ValueError):
            refused_desktop(Mock(), {'plan': []}, '2' * 64, Path('/test'))
