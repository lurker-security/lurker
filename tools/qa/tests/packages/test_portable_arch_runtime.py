import io
from pathlib import PurePosixPath
import tarfile
import unittest

from lurker_lab.suites.packages.portable_arch_runtime import REQUIRED, inspect_runtime


def elf():
    header = bytearray(64)
    header[:7] = b'\x7fELF\x02\x01\x01'
    header[16:21] = b'\x03\x00\x3e\x00\x01'
    header[52] = 64
    return bytes(header)


def dependencies():
    return [{'file': name, 'bundled': True, 'dependencies': [
        {'name': '/lib64/ld-linux-x86-64.so.2', 'path': '/usr/lib/ld-linux-x86-64.so.2',
         'sha256': 'a'*64, 'bundled': False, 'required_versions': ['GLIBC_2.9', 'GLIBC_2.39']}]}
            for name in sorted(REQUIRED)]


class ArchRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.members = {}
        self.data = elf()
        for name in REQUIRED:
            member = tarfile.TarInfo(name)
            member.size = len(self.data)
            self.members[name] = member
            for parent in PurePosixPath(name).parents:
                directory = tarfile.TarInfo(str(parent))
                directory.type = tarfile.DIRTYPE
                self.members[str(parent)] = directory
        self.manifest = {'files': {name: {'executable': True} for name in REQUIRED},
                         'native_dependencies': dependencies()}

    def extractfile(self, member):
        return io.BytesIO(self.data)

    def inspect(self):
        return inspect_runtime(self, self.members, self.manifest)

    def test_numeric_floor_and_architecture(self):
        self.assertEqual(self.inspect(), '2.39')
        self.data = self.data.replace(b'\x3e', b'\xb7')
        with self.assertRaisesRegex(ValueError, 'AMD64'):
            self.inspect()

    def test_paths_and_declared_dependencies(self):
        dependency = self.manifest['native_dependencies'][0]['dependencies'][0]
        dependency['path'] = '/tmp/libc.so.6'
        with self.assertRaisesRegex(ValueError, 'directories'):
            self.inspect()
        dependency.update(path='../../libc.so.6', bundled=True)
        with self.assertRaisesRegex(ValueError, 'leaves'):
            self.inspect()
        dependency.update(path='/usr/lib/libc.so.6', name='libc.so.6', bundled=False)
        with self.assertRaisesRegex(ValueError, 'ELF dependency'):
            self.inspect()

    def test_incomplete_inventory(self):
        self.manifest['native_dependencies'].pop()
        with self.assertRaisesRegex(ValueError, 'incomplete'):
            self.inspect()
