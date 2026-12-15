import unittest

from lurker_lab.common.formats.arch_metadata import DEPENDENCIES, inspect_metadata


def metadata():
    package = ('# native inert package metadata\npkgname = lurker\npkgbase = lurker\nxdata = pkgtype=pkg\npkgver = 0.1.0-1\n'
               'pkgdesc = Inert tool control\nurl = \nbuilddate = 1700000000\npackager = Inert Packager\nsize = 123\narch = x86_64\nlicense = GPL-3.0-only\n')
    package += ''.join('depend = ' + name + '\n' for name in sorted(DEPENDENCIES | {'glibc>=2.39'}))
    build = ('format = 2\npkgname = lurker\npkgbase = lurker\npkgver = 0.1.0-1\npkgarch = x86_64\npkgbuild_sha256sum = ' + 'a'*64
             + '\npackager = Inert Packager\nbuilddate = 1700000000\nbuilddir = /private/control/build\nstartdir = /private/control/source\n'
               'buildtool = makepkg\nbuildtoolver = 7.1.0\nbuildenv = !sign\noptions = !strip\ninstalled = glibc-2.43-1-x86_64\n')
    return package.encode(), build.encode()


class ArchMetadataControls(unittest.TestCase):
    def inspect(self, package, build):
        return inspect_metadata(package, build, '0.1.0', 'x86_64', '2.39', 123)

    def test_native_identity_dependencies_and_build_context_match(self):
        value = self.inspect(*metadata())
        self.assertEqual(value['version'], '0.1.0-1')
        self.assertEqual(value['bytes'], 123)
        self.assertIn('glibc>=2.39', value['dependencies'])
        self.assertEqual(value['pkgbuild_sha256'], 'a'*64)

    def test_changed_identity_dependencies_sizes_and_repeated_scalars_are_rejected(self):
        package, build = metadata()
        for changed in (package.replace(b'arch = x86_64', b'arch = other'), package.replace(b'size = 123', b'size = 124'),
                        package.replace(b'glibc>=2.39', b'glibc>=2.38'), package + b'depend = sudo\n', package + b'pkgname = lurker\n',
                        package + b'backup = etc/unrelated\n', package.replace(b'license = GPL-3.0-only\n', b'')):
            with self.subTest(changed=changed[-80:]), self.assertRaises(ValueError):
                self.inspect(changed, build)

    def test_build_context_must_match_and_cannot_have_hidden_code_fields(self):
        package, build = metadata()
        for changed in (build.replace(b'pkgver = 0.1.0-1', b'pkgver = 0.2.0-1'), build.replace(b'format = 2', b'format = 3'),
                        build.replace(b'a'*64, b'x'*64), build.replace(b'builddir = /private/control/build', b'builddir = relative'),
                        build + b'install = executable-hook\n', build.replace(b'builddate = 1700000000', b'builddate = 1700000001')):
            with self.subTest(changed=changed[-80:]), self.assertRaises(ValueError):
                self.inspect(package, changed)
