import gzip
import unittest

from lurker_lab.common.formats.arch_mtree import inspect_mtree, mtree_word


class ArchMtreeControls(unittest.TestCase):
    def setUp(self):
        self.expected = {'usr': {'kind': 'dir', 'mode': 0o755},
                         'usr/file with space': {'kind': 'file', 'mode': 0o644, 'bytes': 8, 'sha256': 'a'*64},
                         'usr/link': {'kind': 'link', 'mode': 0o777, 'target': 'file with space'}}
        self.text = ('#mtree\n/set type=file uid=0 gid=0 mode=644\n./usr type=dir mode=755 time=1700000000.0\n'
                     './usr/file\\040with\\040space size=8 time=1700000000.0 sha256digest=' + 'a'*64
                     + '\n/set mode=777\n./usr/link type=link link=file\\040with\\040space time=1700000000.0\n')

    def inspect(self, text):
        return inspect_mtree(gzip.compress(text.encode()), self.expected)

    def test_all_archive_members_match_the_inherited_native_mtree_attributes(self):
        self.assertEqual(self.inspect(self.text), {'valid': True, 'members': 3})
        self.assertEqual(mtree_word(r'caf\303\251'), 'café')

    def test_escaping_changed_records_unknown_directives_and_missing_members_are_rejected(self):
        for text in (self.text.replace('./usr/link', './../escape'), self.text.replace('size=8', 'size=9'),
                     self.text.replace('sha256digest=' + 'a'*64, 'sha256digest=' + 'b'*64),
                     self.text.replace('uid=0', 'uid=1000'), self.text + './usr time=1700000000.0 type=dir mode=755\n',
                     self.text.replace('/set mode=777', '/unset mode=777'), '\n'.join(self.text.splitlines()[:-1])):
            with self.subTest(text=text[-80:]), self.assertRaises(ValueError):
                self.inspect(text)
        for word in (r'bad\escape', r'bad\000name', r'bad\012name', r'bad\377name'):
            with self.subTest(word=word), self.assertRaises(ValueError):
                mtree_word(word)
