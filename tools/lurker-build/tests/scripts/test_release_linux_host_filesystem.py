"""Retained host-driver verification never rebuilds or executes an artifact."""
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[4]
spec = importlib.util.spec_from_file_location('host_filesystem', Path(__file__).resolve().parents[2] / 'src/backends/build-host-filesystem.py')
host = importlib.util.module_from_spec(spec)
spec.loader.exec_module(host)


class RetainedHostDriver(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(); self.addCleanup(temporary.cleanup)
        self.output = Path(temporary.name)
        builder = host.source_builder()
        (self.output / 'lurker-fs').write_bytes(b'unchanged native filesystem helper')
        (self.output / 'build-config').write_bytes(b'CONFIG_BTRFS_FS=y\n')
        (self.output / 'licenses/Linux').mkdir(parents=True)
        (self.output / 'licenses/Linux.txt').write_bytes(b'license')
        (self.output / 'licenses/Linux/GPL').write_bytes(b'notice')
        inputs = {'repository': builder.SOURCES['lkl'][0], 'revision': builder.SOURCES['lkl'][1],
                  'archive_sha256': builder.SOURCE_ARCHIVE_SHA256['lkl'], 'stable_patch': builder.LKL_STABLE_PATCH,
                  'patch_sha256': builder.FILESYSTEM['patches']['native/linux/userspace/patches/host-io-error.patch']}
        (self.output / 'verified-source-inputs.json').write_text(json.dumps(inputs))
        self.manifest = host.source_identity(builder) | host.host_builders(builder)[0] | {
            'config_sha256': hashlib.sha256((self.output / 'build-config').read_bytes()).hexdigest(),
            'source_inputs': inputs, 'files': {str(path.relative_to(self.output)): {'sha256': hashlib.sha256(path.read_bytes()).hexdigest()}
                                              for path in self.output.rglob('*') if path.is_file()}}
        self.write_manifest()

    def write_manifest(self):
        (self.output / 'host-filesystem-source.json').write_text(json.dumps(self.manifest))

    def test_verify_is_static_and_binds_config_and_executable(self):
        with mock.patch.object(host.subprocess, 'Popen', side_effect=AssertionError('must not execute')):
            self.assertEqual(host.verify_output(self.output), self.manifest)
        (self.output / 'lurker-fs').write_bytes(b'changed')
        with self.assertRaisesRegex(RuntimeError, 'checksum differs'):
            host.verify_output(self.output)

    def test_wrong_protocol_config_and_unsafe_inventory_are_rejected(self):
        self.manifest['protocol'] = 3; self.write_manifest()
        with self.assertRaisesRegex(RuntimeError, 'identity differs'):
            host.verify_output(self.output)
        self.manifest['protocol'] = 5; self.write_manifest()
        self.manifest['config_sha256'] = 'f' * 64; self.write_manifest()
        with self.assertRaisesRegex(RuntimeError, 'config/source verification differs'):
            host.verify_output(self.output)
        self.manifest['files'] = {'../escape': {'sha256': '0' * 64}}; self.write_manifest()
        with self.assertRaisesRegex(RuntimeError, 'Unsafe'):
            host.verify_output(self.output)

    def test_retained_output_requires_the_matching_recipe_and_notices(self):
        self.manifest['builder_sha256'] = '0' * 64
        self.write_manifest()
        with self.assertRaisesRegex(RuntimeError, 'identity differs'):
            host.verify_output(self.output)
        recipes = host.host_builders(host.source_builder())
        self.manifest.update(recipes[0], source_helper_sha256=recipes[1]['source_helper_sha256'])
        self.write_manifest()
        with self.assertRaisesRegex(RuntimeError, 'identity differs'):
            host.verify_output(self.output)
        self.manifest.update(recipes[1])
        self.write_manifest()
        self.assertEqual(host.verify_output(self.output), self.manifest)
        del self.manifest['files']['licenses/Linux/GPL']
        self.write_manifest()
        with self.assertRaisesRegex(RuntimeError, 'incomplete'):
            host.verify_output(self.output)

    def test_export_reuses_compressed_downloads_and_loads_without_the_lab_or_veracrypt(self):
        checkout = self.output / 'checkout'
        builder = 'tools/lurker-build/src/backends/build-host-filesystem.py'
        manifest = 'tools/lurker-build/src/lurker_build/common/dependencies/linux-filesystem.json'
        recipe = {builder, manifest, 'tools/lurker-build/src/lurker_build/common/linux_sources.py',
                  'lurker/native/linux/userspace/patches/lkl.patch',
                  'lurker/native/linux/userspace/patches/host-io-error.patch'}
        for relative in recipe:
            (checkout / relative).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / relative, checkout / relative)
        downloads = self.output / 'downloads'
        downloads.mkdir(mode=0o700)
        inputs = json.loads((checkout / manifest).read_bytes())
        archive = "lkl-" + inputs['lkl']['revision'] + ".tar.gz"
        patch = "patch-" + inputs['stable_patch']['version'] + ".xz"
        for name in ('lkl', 'stable_patch'):
            data = name.encode()
            digest = hashlib.sha256(data).hexdigest()
            inputs[name].update(sha256=digest, bytes=len(data))
            (downloads / digest).write_bytes(data)
        (checkout / manifest).write_text(json.dumps(inputs))
        release = self.output / 'release'
        with mock.patch.object(host, 'ROOT', checkout / 'lurker'), mock.patch('urllib.request.build_opener') as network:
            host.release_sources(self.output, downloads, release, True)
            self.assertTrue((release / 'sources' / archive).samefile(downloads / inputs['lkl']['sha256']))
            self.assertTrue((release / 'sources' / patch).samefile(downloads / inputs['stable_patch']['sha256']))
            (downloads / inputs['stable_patch']['sha256']).unlink()
            with self.assertRaisesRegex(ValueError, 'offline cache'):
                host.release_sources(self.output, downloads, self.output / 'missing', True)
            self.assertFalse((self.output / 'missing').exists())
            network.assert_not_called()
        self.assertEqual({str(p.relative_to(release)) for p in release.rglob('*') if p.is_file()},
                         recipe | {'build-config', f'sources/{archive}', f'sources/{patch}'})
        subprocess.run([sys.executable, '-I', '-S', '-c',
                        f"import runpy; b=runpy.run_path('{builder}')['source_builder'](); "
                        f"b.verify_archive('lkl', b.Path('sources/{archive}')); "
                        "[b.verify_patch(b.ROOT / 'lurker' / p) for p in b.FILESYSTEM['patches']]"],
                       cwd=release, check=True)

    def test_kernel_cache_upgrade_rejects_unknown_object_before_patching(self):
        builder = host.source_builder()
        source = self.output / ('lkl-' + builder.LKL_STABLE_PATCH['version'])
        (source / 'tools/lkl/lib').mkdir(parents=True)
        (source / 'tools/lkl/lib/lkl.o').write_bytes(b'unqualified object')
        (source / '.config').write_bytes(b'CONFIG_BTRFS_FS=y\n')
        proof = self.output / 'proof.json'
        proof.write_text(json.dumps({'schema': 1, 'architecture': host.platform.machine(),
            'kernel_object_sha256': '0' * 64, 'config_sha256': '0' * 64}))
        with mock.patch.object(builder, 'unpack_lkl_stable_patch'), mock.patch.object(host.subprocess, 'run', side_effect=AssertionError('must not patch')):
            with self.assertRaisesRegex(RuntimeError, 'kernel object/config provenance differs'):
                host.prepare_host_source(builder, self.output, True, proof)
        self.assertEqual((source / 'tools/lkl/lib/lkl.o').read_bytes(), b'unqualified object')

    def test_cache_safety_delta_cannot_change_kernel_configuration(self):
        root = self.output / 'recipe'
        patch = root / 'native/linux/userspace/patches/host-io-error.patch'
        patch.parent.mkdir(parents=True)
        patch.write_text('--- a/arch/lkl/configs/defconfig\n+++ b/arch/lkl/configs/defconfig\n')
        with mock.patch.object(host, 'ROOT', root):
            with self.assertRaisesRegex(RuntimeError, 'changes kernel/configuration'):
                host.prepare_host_source(mock.Mock(), self.output, True, None)


if __name__ == '__main__':
    unittest.main()
