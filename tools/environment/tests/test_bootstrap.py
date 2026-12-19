from pathlib import Path
from dataclasses import replace
import subprocess
import shlex
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.records import read_json
from lurker_lab.common.inventory import load_site
from lurker_lab.environment.bootstrap import INSTALL, bootstrap, resolve


class BootstrapTests(unittest.TestCase):
    def test_all_profiles_request_only_missing_bootstrap_tools(self):
        from lurker_lab.environment.bootstrap import missing_packages
        from lurker_lab.environment.profiles import HOST_IDS, load_profile
        for name in HOST_IDS:
            with self.subTest(name=name):
                profile = load_profile(name)
                git, python, *support = profile["bootstrap"]
                self.assertIn("git", git)
                self.assertIn("python", python)
                self.assertTrue(set(support) <= set(profile["packages"]))
                self.assertEqual(missing_packages(profile, {"git": "", "python": "/opt/python"}), [git])
                self.assertEqual(missing_packages(profile, {"git": "/opt/git", "python": ""}), [python])
                self.assertEqual(missing_packages(profile, {"git": "/opt/git", "python": "/opt/python"}), [])

    def test_stock_netbsd_bootstraps_pkgin_and_refreshes_before_initial_packages(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)/'native tools'
            root.mkdir()
            pkgin, pkg_add, template, sudo, commands, updated = (root/name for name in
                ('pkgin', 'pkg_add', 'pkgin-template', 'sudo', 'commands', 'updated'))
            template.write_text('#!/bin/sh\nset -eu\nprintf "%s\\n" "$*" >> '+shlex.quote(str(commands))+'\n'
                'if test "$2" = update; then touch '+shlex.quote(str(updated))+'; else test -f '+shlex.quote(str(updated))+'; fi\n')
            pkg_add.write_text('#!/bin/sh\nset -eu\ntest "$1" = pkgin\n'
                'test "$PKG_PATH" = https://cdn.netbsd.org/pub/pkgsrc/packages/NetBSD/amd64/11.0/All\n'
                'printf "bootstrap-pkgin\\n" >> '+shlex.quote(str(commands))+'\n'
                'cp '+shlex.quote(str(template))+' '+shlex.quote(str(pkgin))+'\nchmod 755 '+shlex.quote(str(pkgin))+'\n')
            sudo.write_text('#!/bin/sh\ntest "$1" = -n || exit 1\nshift\nexec "$@"\n')
            for path in (pkg_add, sudo):
                path.chmod(0o755)
            script = INSTALL.replace('/usr/pkg/bin/pkgin', shlex.quote(str(pkgin))).replace('/usr/sbin/pkg_add', shlex.quote(str(pkg_add)))
            script = script.replace("$(uname -m)", "amd64").replace("$(uname -r)", "11.1")
            for _ in range(2):
                subprocess.run(['/bin/sh', '-c', script, 'native-netbsd-bootstrap', str(sudo), 'pkgin', 'git-base', 'python314'],
                               capture_output=True, check=True)
            self.assertEqual(commands.read_text().splitlines(), ['bootstrap-pkgin', '-y update', '-y install git-base python314',
                                                                '-y update', '-y install git-base python314'])
            pkgin.unlink()
            failed = script.replace(shlex.quote(str(pkg_add)), '/bin/false')
            result = subprocess.run(['/bin/sh', '-c', failed, 'native-netbsd-bootstrap', str(sudo), 'pkgin', 'git-base'], capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(len(commands.read_text().splitlines()), 5)

    def test_stock_gentoo_fetches_its_missing_repository_once_before_initial_packages(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)/'native tools'
            root.mkdir()
            repository, commands = root/'repository', root/'commands'
            portageq, sync, emerge, sudo = (root/name for name in ('portageq', 'sync', 'emerge', 'sudo'))
            # A failed native sync can leave a private, empty repository. The
            # repository path query must run through the administrator tool.
            portageq.write_text('#!/bin/sh\ntest "$LURKER_TEST_ADMIN" = yes || exit 77\n'
                                'printf "%s\\n" '+shlex.quote(str(repository))+'\n')
            sync.write_text('#!/bin/sh\nset -eu\nprintf "sync\\n" >> '+shlex.quote(str(commands))+
                            '\nmkdir -p '+shlex.quote(str(repository/'profiles'))+'\n')
            emerge.write_text('#!/bin/sh\nset -eu\ntest -d '+shlex.quote(str(repository/'profiles'))+
                              '\nprintf "%s\\n" "$*" >> '+shlex.quote(str(commands))+'\n')
            sudo.write_text('#!/bin/sh\ntest "$1" = -n || exit 1\nshift\n'
                            'export LURKER_TEST_ADMIN=yes\nexec "$@"\n')
            for path in (portageq, sync, emerge, sudo):
                path.chmod(0o755)
            script = INSTALL.replace('/usr/bin/portageq', shlex.quote(str(portageq))).replace('/usr/bin/emerge-webrsync', shlex.quote(str(sync))).replace('/usr/bin/emerge', shlex.quote(str(emerge)))
            for _ in range(2):
                subprocess.run(['/bin/sh', '-c', script, 'gentoo-bootstrap-control', str(sudo), 'emerge', 'dev-vcs/git'],
                               capture_output=True, check=True)
            self.assertEqual(commands.read_text().splitlines(), ['sync', '--noreplace --usepkg --getbinpkg dev-vcs/git',
                                                                '--noreplace --usepkg --getbinpkg dev-vcs/git'])
            script = script.replace(shlex.quote(str(sync)), '/bin/false')
            (repository/'profiles').rmdir()
            result = subprocess.run(['/bin/sh', '-c', script, 'gentoo-bootstrap-control', str(sudo), 'emerge', 'dev-vcs/git'],
                                    capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(len(commands.read_text().splitlines()), 3)

    def test_native_arch_initial_install_uses_existing_catalog_and_preserves_installed_packages(self):
        from lurker_lab.environment.pacman_cohort import bootstrap_log
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "native tools"
            root.mkdir()
            pacman, sudo, commands, installed = (root / name for name in ("pacman", "sudo", "commands", "installed"))
            pacman.write_text("#!/bin/sh\nset -eu\nprintf '%s\\n' \"$*\" >> " + shlex.quote(str(commands)) + "\n"
                + "case \"$1\" in\n-Q) printf 'bash 5.3-1\\n'; if test -f " + shlex.quote(str(installed))
                + "; then printf 'python 3.14-1\\ngit 2.56-2\\nperl 5.44-1\\n'; else printf 'python 3.14-1\\n'; fi;;\n"
                + "-Sp) printf 'git 2.56-2\\nperl 5.44-1\\n';;\n"
                + "-S) touch " + shlex.quote(str(installed)) + ";;\n*) exit 64;;\nesac\n")
            sudo.write_text('#!/bin/sh\ntest "$1" = -n || exit 1\nshift\nexec "$@"\n')
            for path in (pacman, sudo):
                path.chmod(0o755)
            script = INSTALL.replace("/usr/bin/pacman", shlex.quote(str(pacman)))
            result = subprocess.run(["/bin/sh", "-c", script, "native-arch-fixture", str(sudo), "pacman", "git", "python"],
                                    capture_output=True, check=True)
            cohort = bootstrap_log(result.stdout)
            self.assertEqual(cohort["before"], {"bash": "5.3-1", "python": "3.14-1"})
            self.assertEqual(cohort["accepted"], {"bash": "5.3-1", "python": "3.14-1", "git": "2.56-2", "perl": "5.44-1"})
            self.assertEqual(commands.read_text().splitlines(), ["-Q",
                "-Sp --needed --noconfirm --print-format %n %v git python", "-S --needed --noconfirm git python", "-Q"])

    def test_native_pkg_is_bootstrapped_once_before_installing_initial_tools(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "native tools"
            root.mkdir()
            package, base, sudo, template = (root / name for name in ("pkg", "base-pkg", "sudo", "pkg-template"))
            log = root / "commands"
            template.write_text("#!/bin/sh\nprintf '%s\\n' \"$*\" >> " + shlex.quote(str(log)) + "\n")
            base.write_text("#!/bin/sh\nset -eu\ntest \"$1\" = bootstrap\ntest \"$2\" = -y\n"
                            + "printf 'bootstrap\\n' >> " + shlex.quote(str(log)) + "\n"
                            + "cp " + shlex.quote(str(template)) + " " + shlex.quote(str(package)) + "\n"
                            + "chmod 755 " + shlex.quote(str(package)) + "\n")
            sudo.write_text('#!/bin/sh\ntest "$1" = -n || exit 1\nshift\nexec "$@"\n')
            for path in (base, sudo):
                path.chmod(0o755)
            script = INSTALL.replace("/usr/local/sbin/pkg", shlex.quote(str(package))).replace("/usr/sbin/pkg", shlex.quote(str(base)))
            for _ in range(2):
                subprocess.run(["/bin/sh", "-c", script, "native-pkg-fixture", str(sudo), "pkg", "git", "python315"],
                               capture_output=True, check=True)
            self.assertEqual(log.read_text().splitlines(), ["bootstrap", "install -y git python315", "install -y git python315"])

    def test_resume_collects_the_original_install_before_resolving_new_tools(self):
        with tempfile.TemporaryDirectory() as temporary:
            journal = Path(temporary) / "bootstrap.json"
            identity = SimpleNamespace(system="Linux", uid=1401, machine="machine", boot="boot", sudo="/usr/bin/sudo")
            profile = {"manager": "apt", "bootstrap": ["git", "python3"]}
            absent = {"python": "", "git": ""}
            present = {"python": "/usr/bin/python3", "git": "/usr/bin/git"}
            state = {"status": "terminal", "exit": 0, "root": "/work/bootstrap/op"}
            with patch("lurker_lab.environment.bootstrap.resolve", side_effect=[absent, present, present]) as resolve_tools, \
                 patch("lurker_lab.environment.bootstrap.bootstrap_jobs.run", return_value=state) as run_job:
                first = bootstrap(None, identity, profile, root=state["root"], token="a" * 32, journal=journal)
                second = bootstrap(None, identity, profile, root=state["root"], token="a" * 32, journal=journal)
            self.assertEqual(first, second)
            self.assertEqual(resolve_tools.call_count, 3)
            self.assertEqual(run_job.call_count, 2)
            self.assertEqual(read_json(journal)["before"], absent)
            with patch("lurker_lab.environment.bootstrap.bootstrap_jobs.run") as run_job:
                with self.assertRaisesRegex(ValueError, "resume inputs"):
                    bootstrap(None, identity, profile | {"bootstrap": ["other"]}, root=state["root"],
                              token="a" * 32, journal=journal)
                run_job.assert_not_called()

    def test_absent_configured_tool_paths_need_correction_before_installation(self):
        host = load_site(Path(__file__).resolve().parents[2] / "conf/site.toml.example").hosts["debian"]
        host = replace(host, tools={"python": "/missing/native/python", "git": "/missing/native/git",
                                    "uv": "/missing/native/uv"})

        class ShellTransport:
            def __init__(self):
                self.host = host

            def shell(self, script, args):
                return subprocess.run(["/bin/sh", "-c", script, "bootstrap-test", *args], capture_output=True, check=True)

        self.assertEqual(resolve(ShellTransport()), {"python": "", "git": ""})
        from lurker_lab.environment.bootstrap import invalid_paths
        self.assertEqual(invalid_paths(host, resolve(ShellTransport()), {"manager": "apt"}), ["python", "git"])

    def test_existing_tools_require_no_installation(self):
        host = load_site(Path(__file__).resolve().parents[2] / "conf/site.toml.example").hosts["debian"]

        class FakeSSH:
            def __init__(self):
                self.host = host
                self.shell_calls = []

            def shell(self, script, args=(), **kwargs):
                self.shell_calls.append(args)
                return subprocess.CompletedProcess([], 0, b"python\t/usr/bin/python3\ngit\t/usr/bin/git\n", b"")

            def python(self, path, code):
                return subprocess.CompletedProcess([], 0, b'{"python":"/usr/bin/python3","version":[3,13,5]}', b"")

        transport = FakeSSH()
        tools, changes = bootstrap(transport, None, {})
        self.assertEqual(changes, [])
        self.assertEqual(len(transport.shell_calls), 1)
        self.assertEqual(tools["interpreter"]["version"], [3, 13, 5])

    def test_mac_configured_homebrew_paths_can_be_installed(self):
        from lurker_lab.environment.bootstrap import invalid_paths
        from lurker_lab.environment.profiles import load_profile
        profile = load_profile("macos")
        tools = {"python": "", "git": ""}
        host = SimpleNamespace(tools={"python": "/opt/homebrew/bin/python3.15", "git": "/opt/homebrew/bin/git"})
        self.assertEqual(invalid_paths(host, tools, profile), [])
        host.tools["python"] = "/opt/homebrew/bin/custom-python"
        self.assertEqual(invalid_paths(host, tools, profile), ["python"])

    def test_configured_paths_are_passed_as_data(self):
        host = load_site(Path(__file__).resolve().parents[2] / "conf/site.toml.example").hosts["macos"]

        class FakeSSH:
            def __init__(self):
                self.host = host

            def shell(self, script, args):
                self.args = args
                return subprocess.CompletedProcess([], 0, b"python\t\ngit\t/usr/bin/git\n", b"")

        transport = FakeSSH()
        self.assertEqual(resolve(transport)["python"], "")
        self.assertEqual(transport.args, ["", "/opt/homebrew/bin/uv", ""])


if __name__ == "__main__":
    unittest.main()
