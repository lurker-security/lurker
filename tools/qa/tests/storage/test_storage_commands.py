from lurker_lab.suites.planning.catalog import LINUX
import unittest

from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.suites.storage.storage_commands import (STORAGE_COMMANDS, default_storage_profile,
                                               storage_cli_command, storage_helper_request, storage_paths)


class StorageCommandControls(unittest.TestCase):
    def test_all_native_defaults_and_filesystems_are_frozen(self):
        expected={'archlinux':('luks','btrfs'),'debian':('luks','btrfs'),'ubuntu':('luks','btrfs'),
                  'fedora':('luks','btrfs'),'opensuse':('luks','btrfs'),'gentoo':('luks','btrfs'),
                  'freebsd':('geli','ufs2'),'netbsd':('cgd','ufs2'),'openbsd':('softraid','ufs2'),
                  'dragonflybsd':('luks1','ufs1'),'macos':('apple','apfs')}
        for host in HOST_IDS:
            profile=default_storage_profile(host)
            self.assertEqual((profile['backend'],profile['filesystem']),expected[host])
            self.assertEqual((profile['size_gb'],profile['size_mib'],profile['logical_image_bytes']),('0.5',512,536870912))
            self.assertEqual(profile['source_bytes'],None if host=='macos' else 536870912)
            self.assertEqual(profile['source_size_policy'],'native-udif-geometry' if host=='macos' else 'exact-file-bytes')
            self.assertNotIn('happy_only',profile)

    def test_cli_create_exercises_implicit_defaults_and_reopen_uses_auto(self):
        image='/private/fixture/vault name.img';point='/protected/case/mount'
        for host in HOST_IDS:
            self.assertEqual(storage_cli_command(host,'/installed/lurker','create',image,point),
                             ['/installed/lurker','create',image,'--size=512MiB'])
            self.assertEqual(storage_cli_command(host,'/installed/lurker','open-write',image,point)[3], 'luks2' if host in LINUX else default_storage_profile(host)['backend'])
            for action in ('open-append','open-verify'):
                self.assertEqual(storage_cli_command(host,'/installed/lurker',action,image,point)[2:-2], ['--method', 'cgd'] if host == 'netbsd' else [])
            for action in STORAGE_COMMANDS:
                argv=storage_cli_command(host,'/installed/lurker',action,image,point)
                self.assertNotIn('--force',argv);self.assertNotIn('--filesystem',argv);self.assertNotIn('--readonly',argv)

    def test_helper_body_contains_exact_private_credential_and_no_access_selector(self):
        secret=b'Private-Storage-Secret-3007';image='/private/vault.img';point='/protected/case/mount'
        for host in HOST_IDS:
            created=storage_helper_request(host,'create',image,point,secret)
            self.assertEqual((created['passphrase'],created['force'],created['filesystem']),(secret.decode(),False,None))
            self.assertEqual(created['volume_type'],default_storage_profile(host)['backend'])
            reopened=storage_helper_request(host,'open-append',image,point,secret)
            self.assertEqual(reopened['volume_type'],'auto');self.assertNotIn('readonly',reopened)
            closed=storage_helper_request(host,'close-verify',image,point)
            self.assertNotIn('passphrase',closed)
            with self.assertRaises(ValueError):storage_helper_request(host,'close-verify',image,point,secret)

    def test_create_selects_the_assigned_backend_and_inner_filesystem(self):
        for host, backend, filesystem in (("ubuntu", "luks", "ufs1"), ("fedora", "luks", "ufs2"),
                                          ("freebsd", "geli", "ufs1"), ("freebsd", "geli", "exfat"),
                                          ("freebsd", "geli", "ntfs"), ("freebsd", "geli", "ext4"),
                                          ("netbsd", "cgd", "ufs1"), ("openbsd", "softraid", "ufs1"),
                                          ("openbsd", "softraid", "ntfs"), ("openbsd", "softraid", "exfat")):
            base = (host, "/installed/lurker")
            paths = ("/private/image", "/fixture/mount")
            self.assertEqual(storage_cli_command(*base, "create", *paths, filesystem=filesystem),
                             [base[1], "create", "--method", "luks2" if backend == "luks" else backend, "--filesystem",
                              filesystem, paths[0], "--size=512MiB"])
            self.assertEqual(storage_cli_command(*base, "open-append", *paths, filesystem=filesystem),
                             storage_cli_command(*base, "open-append", *paths))
        with self.assertRaises(ValueError):
            storage_cli_command("freebsd", "/installed/lurker", "create", *paths, filesystem="apfs")

    def test_luks1_block_file_create_keeps_both_cli_selections(self):
        binary, image, target = '/installed/lurker', '/private/image', '/fixture/mount'
        for filesystem in ('ext4', 'xfs'):
            def command(cipher):
                return storage_cli_command('debian', binary, 'create', image, target, filesystem=filesystem,
                                           create_profile={'backend': 'luks1', 'cipher': cipher})

            self.assertEqual(command('aes'), [binary, 'create', '--method', 'luks1', '--cipher', 'aes',
                                              '--filesystem', filesystem, image, '--size=512MiB'])
            with self.assertRaises(ValueError):
                command('serpent')

    def test_dragonfly_explicit_crypto_profile_is_only_for_native_luks1_create(self):
        profile = {'backend': 'luks1', 'cipher': 'serpent'}
        command = ('/installed/lurker', 'create', '/private/image', '/fixture/mount')
        self.assertEqual(storage_cli_command('dragonflybsd', *command, create_profile=profile)[2:6],
                         ['--method', 'luks1', '--cipher', 'serpent'])
        with self.assertRaises(ValueError):
            storage_cli_command('dragonflybsd', *command, create_profile=profile | {'backend': 'luks'})
        with self.assertRaises(ValueError):
            storage_cli_command('dragonflybsd', *command, filesystem='ufs1', create_profile=profile)

    def test_linux_veracrypt_pins_the_mode_for_every_open(self):
        for host in LINUX:
            for phase in ('write', 'append', 'verify'):
                argv = storage_cli_command(host, '/installed/lurker', 'open-' + phase,
                                           '/private/image', '/fixture/mount', open_backend='veracrypt')
                self.assertEqual(argv[2:-2], ['--method', 'veracrypt', '--mode', 'privileged'])

    def test_unsafe_paths_unknown_actions_and_invalid_credentials_are_refused(self):
        for image,point in (('/dev/loop0','/mount'),('/tmp/../vault','/mount'),('/vault','/vault/mount'),
                            ('relative','/mount'),('//vault','/mount'),('/vault','/'),('/vault\n','/mount')):
            with self.assertRaises(ValueError):storage_paths(image,point)
        for secret in (None,b'tiny',b'Bad-Credential-\n-3007',b'x'*65):
            with self.assertRaises(ValueError):storage_helper_request('debian','create','/vault','/mount',secret)
        with self.assertRaises(ValueError):storage_cli_command('debian','/installed/lurker','force-close','/vault','/mount')
        with self.assertRaises(ValueError):default_storage_profile('unknown')
