from copy import deepcopy
import gzip
import io
from pathlib import Path
import platform
import tarfile
import tempfile
import unittest

from lurker_lab.common.records import sha256_file
from lurker_lab.common.formats.openbsd_metadata import inspect_plist
from lurker_lab.common.formats.openbsd_package import archive_inventory, inspect_openbsd
from openbsd import test_openbsd_metadata as fixtures


class OpenbsdArchiveControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.plist, self.files, self.contents, self.dependencies, self.wantlibs, self.sizes, self.description = fixtures.metadata()

    def archive(self, change=None):
        entries = {}
        for name, data in [('+CONTENTS', self.plist), ('+DESC', self.description)]:
            entry = tarfile.TarInfo(name)
            entry.mode, entry.size, entry.mtime = 0o444, len(data), 1700000000
            entries[name] = (entry, data)
        for rooted, record in self.files.items():
            name = rooted.removeprefix('usr/local/')
            entry = tarfile.TarInfo(name)
            if 'symlink' in record:
                entry.type, entry.mode, entry.linkname = tarfile.SYMTYPE, 0o555, record['symlink']
                entries[name] = (entry, None)
            else:
                data = self.contents[rooted]
                entry.mode, entry.size = 0o555 if record['executable'] else 0o444, len(data)
                entries[name] = (entry, data)
        for entry, _ in entries.values():
            entry.uid, entry.gid, entry.uname, entry.gname = 0, 0, 'root', 'wheel'
        if change:
            change(entries)
        package = self.root/'lurker-0.1.0.tgz'
        with tarfile.open(package, 'w:gz') as output:
            for entry, data in entries.values():
                output.addfile(entry, io.BytesIO(data) if data is not None else None)
        return package

    def inspect(self, package):
        value = archive_inventory(package, self.files)
        inspect_plist(value['controls']['+CONTENTS'], self.files, '0.1.0', 'amd64', self.dependencies,
                      self.wantlibs, value['sizes'], value['controls']['+DESC'])
        return value

    def test_complete_archive_matches_independent_payload_and_controls_without_extraction(self):
        value = self.inspect(self.archive())
        self.assertEqual(value['files'], self.files)
        self.assertEqual(value['sizes'], self.sizes)
        self.assertEqual([path.name for path in self.root.iterdir()], ['lurker-0.1.0.tgz'])

    def test_changed_owners_modes_timestamps_special_types_and_extended_attributes_are_rejected(self):
        name = 'bin/lurker'
        for change in (lambda entries: setattr(entries[name][0], 'uid', 1300), lambda entries: setattr(entries[name][0], 'gname', 'other'),
                       lambda entries: setattr(entries[name][0], 'mode', 0o755), lambda entries: setattr(entries[name][0], 'mode', 0o4555),
                       lambda entries: setattr(entries[name][0], 'mtime', 1700000000), lambda entries: setattr(entries[name][0], 'type', tarfile.LNKTYPE),
                       lambda entries: entries[name][0].pax_headers.update({'SCHILY.xattr.security.capability': 'unplanned'})):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.inspect(self.archive(change))

    def test_duplicate_control_unplanned_payload_and_extra_script_are_rejected(self):
        for name in ('+INSTALL', '+DEINSTALL', '../escape', '/absolute', 'share/lurker/extra'):
            def change(entries):
                entry, data = deepcopy(entries['bin/lurker'])
                entry.name = name
                entries['extra'] = (entry, data)
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.inspect(self.archive(change))
        with self.assertRaises(ValueError):
            self.inspect(self.archive(lambda entries: entries.update({'duplicate': deepcopy(entries['+CONTENTS'])})))

    def test_controls_must_precede_payload_in_the_fixed_native_order(self):
        def reorder(entries):
            first, second = entries['+CONTENTS'], entries['+DESC']
            entries['+CONTENTS'], entries['+DESC'] = second, first
        with self.assertRaises(ValueError):
            self.inspect(self.archive(reorder))

    def test_archive_payload_order_can_differ_from_its_packing_list_order(self):
        def reorder(entries):
            payload = [name for name in entries if not name.startswith('+')]
            for name in reversed(payload):
                value = entries.pop(name)
                entries[name] = value
        self.assertEqual(self.inspect(self.archive(reorder))['files'], self.files)

    def test_internal_links_cannot_escape_cycle_or_resolve_to_missing_objects(self):
        name = 'usr/local/libexec/lurker/runtime/current'
        for target in ('../../../../../../etc/passwd', 'current', 'missing'):
            self.files[name] = {'symlink': target}
            with self.subTest(target=target), self.assertRaises(ValueError):
                self.inspect(self.archive())

    def test_second_archive_hidden_bytes_and_excessive_padding_are_rejected(self):
        for data in (b'hidden nonzero tar bytes', b'\0'*(1024**2+1)):
            package = self.archive()
            with package.open('ab') as output:
                output.write(gzip.compress(data))
            with self.subTest(bytes=len(data)), self.assertRaises(ValueError):
                self.inspect(package)

    def test_concatenated_gzip_members_are_valid_only_when_the_complete_tar_stream_is_valid(self):
        package = self.archive()
        raw = gzip.decompress(package.read_bytes())
        package.write_bytes(b''.join(gzip.compress(raw[index:index+512]) for index in range(0, len(raw), 512)))
        self.assertEqual(self.inspect(package)['files'], self.files)
        with tarfile.open(fileobj=io.BytesIO(raw), mode='r:') as source:
            ending = max(member.offset_data+((member.size+511)//512)*512 for member in source)
        package.write_bytes(gzip.compress(raw[:ending]))
        with self.assertRaises(ValueError):
            self.inspect(package)

    def test_hidden_gnu_extensions_and_oversized_pax_headers_are_rejected_before_tarfile_interprets_them(self):
        for kind, size in ((tarfile.GNUTYPE_LONGNAME, 10), (tarfile.XGLTYPE, 10), (tarfile.XHDTYPE, 65537)):
            package = self.archive()
            original = gzip.decompress(package.read_bytes())
            extra = tarfile.TarInfo('unapproved-header')
            extra.type, extra.size = kind, size
            package.write_bytes(gzip.compress(extra.tobuf()+b'x'*512+original))
            with self.subTest(kind=kind, bytes=size), self.assertRaises(ValueError):
                self.inspect(package)

    def test_duplicate_or_ambiguous_pax_keys_cannot_select_different_native_paths(self):
        def record(value):
            length = len(value)+2
            while length != len(str(length))+1+len(value):
                length = len(str(length))+1+len(value)
            return str(length).encode()+b' '+value
        for body in (record(b'path=+CONTENTS\n')*2, record(b'unknown=anything\n'), b'999 path=truncated\n'):
            package = self.archive()
            original = gzip.decompress(package.read_bytes())
            extra = tarfile.TarInfo('PaxHeader')
            extra.type, extra.size = tarfile.XHDTYPE, len(body)
            package.write_bytes(gzip.compress(extra.tobuf()+body+b'\0'*((-len(body))%512)+original))
            with self.subTest(body=body), self.assertRaises(ValueError):
                self.inspect(package)


@unittest.skipUnless(platform.system() == 'OpenBSD', 'native OpenBSD package creation and complete archive audit are required')
class NativeOpenbsdPackageControls(unittest.TestCase):
    def setUp(self):
        self.native = fixtures.NativeOpenbsdMetadataControls()
        self.native.setUp()
        self.addCleanup(self.native.doCleanups)

    def inspect(self, package, sha=None):
        return inspect_openbsd(package, sha or sha256_file(package), self.native.files, '0.1.0', platform.release(),
                               self.native.architecture, self.native.dependencies, self.native.wantlibs)

    def test_real_native_archive_passes_complete_independent_audit(self):
        value = self.inspect(self.native.build())
        self.assertTrue(value['valid'])
        self.assertTrue(value['scripts_absent'])
        self.assertEqual(value['files'], self.native.files)

    def test_real_native_long_path_and_link_extensions_are_bound_to_the_planned_payload(self):
        old = 'usr/local/libexec/lurker/runtime/data'
        name = 'usr/local/libexec/lurker/runtime/'+'data-'+'a'*120
        self.native.files[name] = self.native.files.pop(old)
        self.native.contents[name] = self.native.contents.pop(old)
        self.native.files['usr/local/libexec/lurker/runtime/current'] = {'symlink': Path(name).name}
        value = self.inspect(self.native.build())
        self.assertEqual(value['files'], self.native.files)

    def test_native_executable_metadata_or_a_wrong_artifact_digest_cannot_receive_credit(self):
        package = self.native.build(script=True)
        with self.assertRaises(ValueError):
            self.inspect(package)
        self.assertFalse((self.native.root/'must-not-exist').exists())
        with self.assertRaises(ValueError):
            self.inspect(package, '0'*64)
