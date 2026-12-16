import hashlib
import json
import stat
import unittest

from lurker_lab.common.formats.rpm_headers import DEPENDENCIES, HOOKS, IDENTITY, dependency_inventory, header_inventory


def files():
    result = {'usr/lib/lurker/bin/' + name: {'sha256': hashlib.sha256(name.encode()).hexdigest(), 'executable': True}
              for name in ('lurker', 'lurker-helper', 'lurker-desktop')}
    result.update({'usr/bin/' + name: {'symlink': '../lib/lurker/bin/' + name} for name in ('lurker', 'lurker-desktop')})
    result.update({name: {'sha256': 'b' * 64, 'executable': False} for name in (
        'usr/lib/lurker/share/lurker/manifest.json', 'usr/share/applications/io.lurker.desktop.desktop', 'usr/share/pixmaps/lurker.png')})
    return result


def header(expected):
    lines = [json.dumps(value) for value in ('lurker', '0.1.0', '1', 'x86_64', 0, 'linux', 'GPL-3.0-only', 'cpio', 8)]
    lines += ['false'] * len(HOOKS)
    for name, record in expected.items():
        mode = stat.S_IFLNK | 0o777 if 'symlink' in record else stat.S_IFREG | (0o755 if record['executable'] else 0o644)
        values = ['/' + name, mode, 'root', 'root', 0, None, None, record.get('sha256', ''), record.get('symlink', '')]
        lines.append('\t'.join('(none)' if value is None else json.dumps(value) for value in values))
    return '\n'.join(lines) + '\n'


class RpmHeaderControls(unittest.TestCase):
    def test_identity_hashes_and_links_match_the_fixed_linux_payload(self):
        expected = files()
        observed = header_inventory(header(expected), expected, '0.1.0', 'x86_64')
        self.assertEqual(observed['files'], expected)
        self.assertTrue(observed['hooks_absent'])
        self.assertEqual(observed['identity']['FILEDIGESTALGO'], 8)

    def test_scriptlets_triggers_flags_and_changed_identity_cannot_be_admitted(self):
        content, expected = header(files()), files()
        for index in range(len(HOOKS)):
            lines = content.splitlines()
            lines[len(IDENTITY) + index] = 'true'
            with self.subTest(hook=HOOKS[index]), self.assertRaises(ValueError):
                header_inventory('\n'.join(lines), expected, '0.1.0', 'x86_64')
        for changed in (content.replace('"root"', '"developer"', 1), content.replace('\t0\t(none)', '\t64\t(none)', 1),
                        content.replace('"x86_64"', '"aarch64"', 1), content.replace('"cpio"', '"tar"', 1),
                        content.replace('"' + 'b' * 64 + '"', '"' + 'c' * 64 + '"', 1)):
            with self.subTest(changed=changed[:100]), self.assertRaises(ValueError):
                header_inventory(changed, expected, '0.1.0', 'x86_64')

    def test_extra_special_empty_directories_and_duplicate_paths_are_rejected(self):
        expected = files()
        original = header(expected)
        for values in (['/etc/unrelated', stat.S_IFDIR | 0o755, 'root', 'root', 0, None, None, '', ''],
                       ['/usr/lib/lurker/device', stat.S_IFCHR | 0o644, 'root', 'root', 0, None, None, '', '']):
            with self.assertRaises(ValueError):
                header_inventory(original + '\t'.join(json.dumps(value) for value in values) + '\n', expected, '0.1.0', 'x86_64')
        with self.assertRaises(ValueError):
            header_inventory(original + original.splitlines()[-1] + '\n', expected, '0.1.0', 'x86_64')

    def test_distribution_requirements_and_compiled_libc_floor_are_complete(self):
        for distribution, requirements in DEPENDENCIES.items():
            rows = [[name, '', 0] for name in sorted(requirements)] + [['glibc', '2.39', 12], ['rpmlib(FileDigests)', '4.6.0-1', 16777226]]
            content = '\n'.join('\t'.join(json.dumps(value) for value in row) for row in rows)
            observed = dependency_inventory(content, distribution, '2.39')
            self.assertEqual(observed['glibc'], {'version': '2.39', 'flags': 12})
            for changed in (content.replace('"2.39"', '"2.38"'), '\n'.join(content.splitlines()[1:]),
                            content + '\n"unplanned-runtime"\t""\t0', content + '\n' + content.splitlines()[0]):
                with self.subTest(distribution=distribution), self.assertRaises(ValueError):
                    dependency_inventory(changed, distribution, '2.39')
