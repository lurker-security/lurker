from pathlib import Path
import stat
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.environment import portage_packages as packages
from lurker_lab.environment.profiles import load_profile


class PortageUseTests(unittest.TestCase):
    requirements = {"x11-libs/libxkbcommon": ["X", "wayland"]}
    atom = "x11-libs/libxkbcommon[X,wayland]"

    def test_doctor_checks_installed_features_without_a_managed_file(self):
        self.assertEqual(load_profile("gentoo")["portage_use"], self.requirements)
        with patch.object(packages, "query", side_effect=["libxkbcommon-1.0", ""]) as query:
            self.assertEqual(packages.missing_use(self.requirements), [])
            query.assert_called_once_with([packages.PORTAGEQ, "best_version", "/", self.atom])
            self.assertEqual(packages.missing_use(self.requirements), [self.atom])

    def plan(self, enabled, *, installed=True, masked=(), upgrade=False):
        repo = Mock()
        repo.aux_get.return_value = ["+X wayland"]
        current = Mock()
        current.match.side_effect = [installed, True]
        settings = Mock(usemask=set(masked))
        settings.__getitem__ = Mock(return_value=enabled)
        portage = Mock(db={"/": {"porttree": Mock(dbapi=repo), "vartree": Mock(dbapi=current)}})
        portage.config.return_value = settings
        with patch.dict("sys.modules", portage=portage):
            return packages.use_plan(self.requirements, upgrade=upgrade)

    def test_native_settings_need_no_file_and_only_incomplete_installs_rebuild(self):
        with patch.object(packages, "use_file") as path:
            self.assertEqual(self.plan("X wayland"), {"lines": [], "rebuild": [], "destination": None})
            self.assertEqual(self.plan("X")["lines"], [])
            self.assertEqual(self.plan("X wayland", installed=False)["rebuild"], [self.atom])
            path.assert_not_called()

    def test_only_missing_available_flags_can_be_added(self):
        with patch.object(packages, "use_file", return_value=Path("/etc/portage/package.use")):
            self.assertEqual(self.plan("X", upgrade=True)["lines"], ["x11-libs/libxkbcommon wayland"])
            with self.assertRaisesRegex(ValueError, "masked"):
                self.plan("X", installed=False, masked=["wayland"])

    def test_accept_protected_native_file_or_directory_and_reject_unsafe_paths(self):
        path = Path("/etc/portage/package.use")
        directory = SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o755)
        with patch.object(Path, "lstat") as inspect:
            inspect.return_value = SimpleNamespace(st_uid=0, st_mode=stat.S_IFREG | 0o644)
            self.assertEqual(packages.use_file(), path)
            inspect.side_effect = [directory, FileNotFoundError()]
            self.assertEqual(packages.use_file(), path / "zz-lurker-lab")
            for uid, mode in ((0, stat.S_IFLNK), (1, stat.S_IFREG), (0, stat.S_IFREG | 0o664)):
                inspect.side_effect = [directory, SimpleNamespace(st_uid=uid, st_mode=mode)]
                with self.assertRaises(ValueError):
                    packages.use_file()
