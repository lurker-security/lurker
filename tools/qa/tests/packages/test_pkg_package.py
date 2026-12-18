from lurker_lab.common.recipes.desktop_assets import DESKTOP_PATHS
from copy import deepcopy
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import subprocess
import tarfile
import tempfile
import unittest

from lurker_lab.common.records import sha256_file
from lurker_lab.common.formats.pkg_package import inspect_pkg, native_checksums
from packages.test_elf_libraries import elf_fixture


def expected_payload():
    data = {"usr/local/bin/" + name: ("native fixture " + name).encode() for name in ("lurker", "lurker-helper", "lurker-desktop")}
    data.update({"usr/local/" + path: b"desktop fixture" for path in DESKTOP_PATHS})
    data["usr/local/share/lurker/manifest.json"] = b"fixed stage manifest\n"
    data["usr/local/libexec/lurker/runtime/java$Nested.class"] = b"fixed private runtime\n"
    files = {name: {"sha256": hashlib.sha256(value).hexdigest(), "executable": "/bin/" in name} for name, value in data.items()}
    files["usr/local/libexec/lurker/runtime/current"] = {"symlink": "java$Nested.class"}
    return data, files


class PkgInspectionTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.data, self.files = expected_payload()
        self.compact = {"name": "lurker", "origin": "security/lurker", "version": "0.1.0", "prefix": "/usr/local", "abi": "FreeBSD:15:amd64", "arch": "freebsd:15:x86:64",
                        "licenses": ["GPLv3"], "categories": ["security"], "annotations": {"FreeBSD_version": "1501000"}}
        self.full = deepcopy(self.compact)
        self.full["files"] = {"/" + name: {"sum": "1$" + hashlib.sha256(record["symlink"].encode() if "symlink" in record else self.data[name]).hexdigest(), "uname": "root", "gname": "wheel",
                                        "perm": "0777" if "symlink" in record else "0755" if record["executable"] else "0644"}
                              for name, record in self.files.items()}
        for name, record in self.files.items():
            if "symlink" in record:
                self.full["files"]["/" + name]["symlink_target"] = record["symlink"]

    def inspect(self, *, extra=None, owner="root", hardlink=False, symlink_mode=0o777, symlink_size=0):
        package = self.root / "candidate.pkg"
        with tarfile.open(package, "w:xz") as archive:
            for name, value in (("+COMPACT_MANIFEST", self.compact), ("+MANIFEST", self.full)):
                content = json.dumps(value).encode()
                member = tarfile.TarInfo(name)
                member.mode, member.uname, member.gname, member.size = 0o644, "root", "wheel", len(content)
                archive.addfile(member, io.BytesIO(content))
            for name, record in self.files.items():
                member = tarfile.TarInfo("/" + name)
                member.uname, member.gname, member.uid, member.gid = owner, "wheel", 1300, 1300
                if "symlink" in record:
                    member.type, member.linkname, member.mode = tarfile.SYMTYPE, record["symlink"], symlink_mode
                    member.size = symlink_size
                    archive.addfile(member, io.BytesIO(b'x' * symlink_size))
                else:
                    member.mode, member.size = 0o755 if record["executable"] else 0o644, len(self.data[name])
                    if hardlink:
                        member.type, member.linkname = tarfile.LNKTYPE, "/usr/local/bin/lurker"
                    archive.addfile(member, io.BytesIO(self.data[name]))
            if extra:
                archive.addfile(extra)
        return inspect_pkg(package, sha256_file(package), self.files, "0.1.0", "FreeBSD:15:amd64", "freebsd:15:x86:64", "FreeBSD", "1501000", {})

    def test_complete_private_payload_and_native_owner_names_are_verified(self):
        result = self.inspect()
        self.assertTrue(result["valid"])
        self.assertEqual(result["files"], self.files)

    def test_private_symlink_mode_must_still_match_native_manifest_metadata(self):
        path = '/usr/local/libexec/lurker/runtime/current'
        self.full['files'][path]['perm'] = '0700'
        self.assertTrue(self.inspect(symlink_mode=0o700)['valid'])
        self.full['files'][path]['perm'] = '0755'
        with self.assertRaisesRegex(ValueError, 'metadata disagrees'):
            self.inspect(symlink_mode=0o700)

    def test_symlink_mode_exception_cannot_admit_other_modes_or_data(self):
        for mode, size in ((0o644, 0), (0o775, 0), (0o700, 1)):
            with self.subTest(mode=mode, size=size), self.assertRaisesRegex(ValueError, 'invalid mode or size'):
                self.inspect(symlink_mode=mode, symlink_size=size)

    def add_elf_library(self):
        name = 'usr/local/libexec/lurker/runtime/libprivate.so.2'
        self.data[name] = elf_fixture()
        sha = hashlib.sha256(self.data[name]).hexdigest()
        self.files[name] = {'sha256': sha, 'executable': False}
        self.full['files']['/' + name] = {'sum': '1$' + sha, 'uname': 'root', 'gname': 'wheel', 'perm': '0644'}
        for record in (self.compact, self.full):
            record.update(shlibs_required=['libbase.so.1'], shlibs_provided=['libprivate.so.2'])
        return name

    def test_native_library_metadata_is_verified_against_the_admitted_elf_bytes(self):
        self.add_elf_library()
        self.assertTrue(self.inspect()['valid'])

    def test_missing_extra_or_duplicate_library_declarations_cannot_pass(self):
        self.add_elf_library()
        for mutation in ('missing', 'extra', 'duplicate', 'wrong-type'):
            for record in (self.compact, self.full):
                record.update(shlibs_required=['libbase.so.1'], shlibs_provided=['libprivate.so.2'])
                if mutation == 'missing': record.pop('shlibs_provided')
                elif mutation == 'extra': record['shlibs_required'].append('libforeign.so')
                elif mutation == 'duplicate': record['shlibs_provided'].append('libprivate.so.2')
                else: record['shlibs_required'] = [False]
            with self.subTest(mutation=mutation), self.assertRaisesRegex(ValueError, 'shared-library metadata'):
                self.inspect()

    def test_library_names_do_not_override_the_independent_payload_digests(self):
        name = self.add_elf_library()
        self.data[name] = elf_fixture(('libchanged.so',))
        with self.assertRaisesRegex(ValueError, 'payload differs'):
            self.inspect()

    def test_administrator_auditor_embeds_the_same_library_reader(self):
        from lurker_lab.suites.packages.pkg_program import AUDITOR_SOURCE
        self.add_elf_library()
        self.inspect()
        namespace = {};exec(compile(AUDITOR_SOURCE, '<fixed-native-pkg-auditor>', 'exec'), namespace)
        package = self.root / 'candidate.pkg'
        value = namespace['inspect_pkg'](package, sha256_file(package), self.files, '0.1.0',
                                         'FreeBSD:15:amd64', 'freebsd:15:x86:64', 'FreeBSD', '1501000', {})
        self.assertTrue(value['valid'])

    def test_install_script_cannot_hide_in_an_otherwise_matching_manifest(self):
        self.compact["scripts"] = self.full["scripts"] = {"post-install": "exit 0"}
        with self.assertRaisesRegex(ValueError, "unapproved control fields"):
            self.inspect()

    def test_checksum_of_archive_cannot_replace_independent_payload_verification(self):
        self.data["usr/local/bin/lurker"] = b"changed candidate"
        with self.assertRaisesRegex(ValueError, "payload differs"):
            self.inspect()

    def test_unrelated_empty_directory_is_rejected(self):
        member = tarfile.TarInfo("/etc/unrelated")
        member.type = tarfile.DIRTYPE
        with self.assertRaisesRegex(ValueError, "unexpected or special"):
            self.inspect(extra=member)

    def test_manifest_file_owner_cannot_disagree_with_tar_owner(self):
        self.full["files"]["/usr/local/bin/lurker"]["uname"] = "nobody"
        with self.assertRaisesRegex(ValueError, "metadata disagrees"):
            self.inspect()

    def test_payload_must_use_native_root_wheel_names(self):
        with self.assertRaisesRegex(ValueError, "root/wheel"):
            self.inspect(owner="nobody")

    def test_compact_manifest_cannot_conceal_different_dependencies(self):
        self.compact["deps"] = {"foreign": {"origin": "misc/foreign", "version": "1.0"}}
        with self.assertRaisesRegex(ValueError, "manifests disagree"):
            self.inspect()

    def test_all_declared_dependencies_must_match_the_native_expectation(self):
        self.compact["deps"] = self.full["deps"] = {"foreign": {"origin": "misc/foreign", "version": "1.0"}}
        with self.assertRaisesRegex(ValueError, "dependencies differ"):
            self.inspect()

    def test_private_link_cannot_escape_its_declared_payload(self):
        self.files["usr/local/libexec/lurker/runtime/current"]["symlink"] = "../../../../../../etc/passwd"
        with self.assertRaisesRegex(ValueError, "leaves the payload root"):
            self.inspect()

    def test_hardlink_members_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "unexpected or special"):
            self.inspect(hardlink=True)

    def test_manifest_checksum_must_match_the_actual_file_bytes(self):
        self.full["files"]["/usr/local/bin/lurker"]["sum"] = "1$" + "0" * 64
        with self.assertRaisesRegex(ValueError, "metadata disagrees"):
            self.inspect()

    def test_historical_native_blake2_checksum_matches_a_native_fixture(self):
        _, checksums = native_checksums(io.BytesIO(b"fixture\n"))
        self.assertIn("2$aerjagk6qhhzfs8ejn5wuumtdpz5r3o53yieay8piyzo5pwbrsb7w57hci1tbbbw94h6qo96jcn16uc79ube39pxr3b9jab4k5791gy", checksums)


@unittest.skipUnless(platform.system() in {"FreeBSD", "DragonFly"} and Path("/usr/local/sbin/pkg").is_file(), "native BSD pkg tooling is required")
class NativePkgCreationTests(unittest.TestCase):
    def test_native_created_package_matches_independent_stage_expectations(self):
        original = os.umask(0o077)
        self.addCleanup(os.umask, original)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            data, files = expected_payload()
            for name, record in files.items():
                path = root / "image" / name
                path.parent.mkdir(parents=True, exist_ok=True)
                if "symlink" in record:
                    path.symlink_to(record["symlink"])
                else:
                    path.write_bytes(data[name])
                    path.chmod(0o755 if record["executable"] else 0o644)
            abi = subprocess.check_output(["/usr/local/sbin/pkg", "config", "ABI"], text=True).strip()
            altabi = subprocess.check_output(["/usr/local/sbin/pkg", "config", "ALTABI"], text=True).strip()
            release = subprocess.check_output(["/sbin/sysctl", "-n", "kern.osreldate"], text=True).strip()
            metadata = {"name": "lurker", "version": "0.1.0", "origin": "security/lurker", "prefix": "/usr/local", "abi": abi,
                        "comment": "Native fixture", "maintainer": "Lurker maintainers", "desc": "Native package protocol fixture",
                        "categories": ["security"], "licenses": ["GPLv3"], "deps": {}, "annotations": {platform.system() + "_version": release}}
            meta = root / "meta"
            meta.mkdir()
            (meta / "+MANIFEST").write_text(json.dumps(metadata))
            plist = root / "plist"
            plist.write_text("@owner root\n@group wheel\n" + "\n".join(name.removeprefix("usr/local/") for name in sorted(files)) + "\n")
            subprocess.run(["/usr/local/sbin/pkg", "create", "-f", "txz", "-m", str(meta), "-p", str(plist),
                            "-r", str(root / "image"), "-o", str(root)], capture_output=True, timeout=30, check=True)
            package = root / "lurker-0.1.0.pkg"
            result = inspect_pkg(package, sha256_file(package), files, "0.1.0", abi, altabi, platform.system(), release, {})
            self.assertTrue(result["valid"])
            self.assertEqual(result["files"], files)
