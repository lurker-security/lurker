import hashlib
import io
import stat
import unittest

from lurker_lab.common.formats.cpio import inspect_newc


def archive(items, *, crc=False):
    result = bytearray()
    for index, (name, mode, data, overrides) in enumerate([*items, ('TRAILER!!!', 0, b'', {})], 1):
        fields = [index, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(name.encode()) + 1, sum(data) & 0xffffffff if crc else 0]
        for position, value in overrides.items():
            fields[position] = value
        header = (b'070702' if crc else b'070701') + ''.join(f'{value:08x}' for value in fields).encode()
        member = header + name.encode() + b'\0'
        result.extend(member + b'\0' * ((-len(member)) % 4))
        result.extend(data + b'\0' * ((-len(data)) % 4))
    return bytes(result) + b'\0' * ((-len(result)) % 512)


class NewcPayloadTests(unittest.TestCase):
    def fixture(self):
        return [('usr', stat.S_IFDIR | 0o755, b'', {}),
                ('./usr/private', stat.S_IFDIR | 0o755, b'', {}),
                ('usr/private/tool', stat.S_IFREG | 0o755, b'inert native executable bytes', {}),
                ('usr/private/notice', stat.S_IFREG | 0o644, b'license', {}),
                ('usr/alias', stat.S_IFLNK | 0o777, b'private/tool', {})]

    def test_inventory_hashes_bytes_modes_and_internal_links_without_extraction(self):
        for crc in (False, True):
            result = inspect_newc(io.BytesIO(archive(self.fixture(), crc=crc)))
            self.assertEqual(result['directories'], ['usr', 'usr/private'])
            self.assertEqual(result['files']['usr/private/tool'], {'sha256': hashlib.sha256(b'inert native executable bytes').hexdigest(), 'executable': True})
            self.assertEqual(result['files']['usr/private/notice']['executable'], False)
            self.assertEqual(result['files']['usr/alias'], {'symlink': 'private/tool'})

    def test_duplicate_traversal_unsafe_links_and_nondirectory_ancestors_are_rejected(self):
        variants = [self.fixture() + [self.fixture()[2]],
                    [('../escape', stat.S_IFREG | 0o644, b'bad', {})],
                    [('usr/alias', stat.S_IFLNK | 0o777, b'/etc/passwd', {})],
                    [('usr/alias', stat.S_IFLNK | 0o777, b'../outside', {})],
                    [('usr/alias', stat.S_IFLNK | 0o777, b'alias', {})],
                    [('usr/a', stat.S_IFREG | 0o644, b'bad', {}), ('usr/a/child', stat.S_IFREG | 0o644, b'bad', {})]]
        for items in variants:
            with self.subTest(items=items), self.assertRaises(ValueError):
                inspect_newc(io.BytesIO(archive(items)))

    def test_internal_directory_link_preserves_the_staging_link_contract(self):
        items = self.fixture() + [('usr/runtime', stat.S_IFLNK | 0o777, b'private', {})]
        result = inspect_newc(io.BytesIO(archive(items)))
        self.assertEqual(result['files']['usr/runtime'], {'symlink': 'private'})
        self.assertEqual(result['directories'], ['usr', 'usr/private'])

    def test_privileged_modes_owners_hardlinks_and_special_files_are_rejected(self):
        variants = [(stat.S_IFREG | 0o4755, {}), (stat.S_IFREG | 0o666, {}), (stat.S_IFREG | 0o644, {2: 1000}),
                    (stat.S_IFREG | 0o644, {3: 1000}), (stat.S_IFREG | 0o644, {4: 2}),
                    (stat.S_IFCHR | 0o644, {}), (stat.S_IFREG | 0o644, {9: 1})]
        for mode, overrides in variants:
            with self.subTest(mode=mode, overrides=overrides), self.assertRaises(ValueError):
                inspect_newc(io.BytesIO(archive([('usr/file', mode, b'data', overrides)])))

    def test_truncation_crc_changes_and_nonzero_trailing_data_are_rejected(self):
        data = archive(self.fixture(), crc=True)
        for changed in (data[:80], data[:150], data.replace(b'license', b'License'), data + b'nonzero'):
            with self.subTest(length=len(changed)), self.assertRaises(ValueError):
                inspect_newc(io.BytesIO(changed))
