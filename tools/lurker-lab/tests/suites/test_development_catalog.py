import hashlib
import unittest

from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.common.records import json_bytes
from lurker_lab.suites.catalog import LINUX, pilot_catalog
from lurker_lab.suites.development_catalog import development_catalog
from lurker_lab.suites.operations import supported_operations
from lurker_lab.suites.qualification_scope import bsd_macos_worker_loss_keys, linux_worker_loss_key
from lurker_lab.suites.worker import required_capabilities
from lurker_lab.suites.schema import round_plan
from test_schema import plan


class DevelopmentCatalogTests(unittest.TestCase):
    def test_directory_metadata_includes_the_assigned_cryfs_profiles_on_both_bsd_hosts(self):
        from lurker_lab.suites.qualification_scope import metadata_scope_keys

        hosts = ['dragonflybsd', 'openbsd']
        registry = {host: supported_operations(host) for host in hosts}
        catalog, rows = development_catalog(hosts, '1' * 64, registry, suite='directory-metadata')
        profiles = [row for row in rows if row['id'] == 'V09' and '/cryfs/' in row['key']]
        self.assertEqual({row['host'] for row in profiles}, set(hosts))
        self.assertEqual(len(profiles), 2)
        for row in profiles:
            self.assertIn(row['key'], metadata_scope_keys(row['host']))
            self.assertIn('file.cms-shared', required_capabilities(catalog['recipes'][row['recipe_sha256']]))
            self.assertIn('native-create-profile-match', row['assertions'])
            self.assertIn('created-vault-closed', row['assertions'])

    def test_linux_btrfs_selection_implements_frozen_file_and_device_v01_rows(self):
        from lurker_lab.suites.qualification_scope import refusal_scope_keys, storage_scope_keys

        registry = {host: supported_operations(host) for host in LINUX}
        catalog, rows = development_catalog(sorted(LINUX), "1" * 64, registry, suite="linux-btrfs")
        cases = [row for row in rows if row["id"] == "V01"]
        self.assertEqual(catalog["kind"], "btrfs-pilot")
        self.assertEqual({(row['host'], row['key'].split('/')[2], row['key'].split('/')[5]) for row in cases},
                         {(host, backend, source) for host in LINUX for backend in ('luks', 'veracrypt')
                          for source in ('file', 'device')})
        self.assertEqual(len(cases), 4 * len(LINUX))
        for row in cases:
            self.assertIn(row["key"], storage_scope_keys(row["host"]))
            observations = row["assertions"].index("payload-verify-source-chain-stable") + 1
            self.assertEqual(row["assertions"][observations:observations + 3],
                             ["reopened-btrfs-owner-access", "reopened-btrfs-unrelated-access-denied",
                              "btrfs-feature-observations-recorded"])
            if '/device/' in row['key']:
                recipe = catalog['recipes'][row['recipe_sha256']]
                file_case = row['key'].replace('/device/', '/file/')
                self.assertIn(file_case, {case['key'] for case in cases})
                self.assertIn(file_case, row['requires'])
                self.assertEqual(recipe['requires'], row['requires'])
                self.assertIs(recipe['parameters']['profile']['physical_device_credit'], False)
                self.assertEqual(required_capabilities(recipe), {'kernel.module.dm_crypt', 'kernel.module.btrfs'})
                self.assertIn('namespace-move-file-between-parents', row['assertions'])
                if '/veracrypt/' in row['key']:
                    self.assertIn('device-tcrypt-profile-match', row['assertions'])
        refused = [row for row in rows if row["id"] == "V04"]
        self.assertEqual({(row['host'], row['key'].split('/')[2]) for row in refused},
                         {(host, backend) for host in LINUX for backend in ('luks', 'veracrypt')})
        self.assertEqual(len(refused), 2 * len(LINUX))
        for row in refused:
            self.assertIn(row["key"], refusal_scope_keys(row["host"]))
            if '/veracrypt/' in row['key']:
                recipe = catalog['recipes'][row['recipe_sha256']]
                self.assertEqual(recipe['parameters']['private_diagnostics']['wrong-passphrase']['no-key'],
                                 'No device header detected with this passphrase.')
            checkpoint = row["assertions"].index("close-write-native-resources-released")
            self.assertEqual(row["assertions"][checkpoint + 1], "wrong-open-installed-source-match")
            self.assertEqual(row["assertions"][checkpoint + 7], "open-append-installed-source-match")
        duplicates = [row for row in rows if row['id'] == 'V05']
        self.assertEqual({row['host'] for row in duplicates}, LINUX)
        self.assertEqual({(row['host'], row['key'].split('/')[2]) for row in duplicates},
                         {(host, backend) for host in LINUX for backend in ('luks', 'veracrypt')})
        self.assertEqual(len(duplicates), 2 * len(LINUX))
        for row in duplicates:
            self.assertIn(row['key'], refusal_scope_keys(row['host']))
            checkpoint = row['assertions'].index('namespace-source-chain-stable')
            self.assertEqual(row['assertions'][checkpoint + 1], 'duplicate-installed-source-match')
            self.assertEqual(row['assertions'][checkpoint + 12], 'close-write-installed-source-match')
        busy = [row for row in rows if row['id'] == 'V06']
        self.assertEqual({row['host'] for row in busy}, LINUX)
        self.assertEqual({(row['host'], row['key'].split('/')[2]) for row in busy},
                         {(host, backend) for host in LINUX for backend in ('luks', 'veracrypt')})
        self.assertEqual(len(busy), 2 * len(LINUX))
        for row in busy:
            self.assertIn(row['key'], refusal_scope_keys(row['host']))
            released = row['assertions'].index('busy-close-consumer-released')
            self.assertEqual(row['assertions'][released + 1], 'close-write-installed-source-match')
        with self.assertRaisesRegex(ValueError, "requires Linux"):
            development_catalog(["freebsd"], "1" * 64, supported_operations("freebsd"), suite="linux-btrfs")

    def test_distribution_selection_uses_only_the_assigned_native_recipes(self):
        expected = {"archlinux": "D01", "debian": "D02", "ubuntu": "D03", "fedora": "D04",
                    "opensuse": "D05", "gentoo": "D06"}
        registry = {host: supported_operations(host) for host in expected}
        catalog, rows = development_catalog(sorted(expected), "1" * 64, registry, suite="distribution")
        self.assertEqual(catalog["kind"], "distribution-pilot")
        ufs1 = {f'{host}/V01/{backend}/ufs1/inner/file/mixed/cli/passphrase/aes/default'
                for host in expected for backend in ('luks', 'luks1', 'veracrypt')}
        ufs1.update(f'{host}/V01/{backend}/ufs1/inner/device/mixed/cli/passphrase/aes/default'
                    for host in expected for backend in ('luks', 'luks1', 'veracrypt'))
        self.assertEqual({row['key'] for row in rows if row['id'] == 'V01'}, ufs1)
        directories = {f'{host}/V02/{backend}/ufs1/backing/file-backed-dir/mixed/cli/passphrase/none/default'
                       for host in expected for backend in ('gocryptfs', 'cryfs', 'cryptomator')}
        self.assertEqual({row['key'] for row in rows if row['id'] == 'V02'}, directories)
        self.assertEqual(len(rows), 9 * len(expected) + len(ufs1) + len(directories))
        self.assertEqual({row["host"]: row["id"] for row in rows if row["id"].startswith("D")}, expected)
        for row in rows:
            if row["id"] in expected.values():
                self.assertEqual(row["requires"][0].split("/")[:2], [row["host"], "B05"])
        with self.assertRaisesRegex(ValueError, "requires an implemented native distribution case"):
            development_catalog(["freebsd"], "1" * 64, supported_operations("freebsd"), suite="distribution")

    def test_regression_selection_freezes_r01_only_on_admitted_native_hosts(self):
        sqlite_hosts = sorted(LINUX | {'freebsd', 'netbsd', 'openbsd', 'dragonflybsd'})
        hosts = sorted(set(HOST_IDS) - {'macos'})
        registered = {host: supported_operations(host) for host in HOST_IDS}
        catalog, rows = development_catalog(hosts, '1' * 64, registered, suite='regression')
        self.assertEqual(catalog['kind'], 'regression-pilot')
        sqlite = [row for row in rows if row['id'] == 'R01']
        self.assertEqual([row['host'] for row in sqlite], sqlite_hosts)
        for row in sqlite:
            self.assertEqual(len(row['requires']), 1)
            self.assertEqual(row['requires'][0].split('/')[:2], [row['host'], 'B05'])
        bounded = [row for row in rows if row['id'] == 'R05']
        self.assertEqual([row['host'] for row in bounded], hosts)
        for row in bounded:
            recipe = catalog['recipes'][row['recipe_sha256']]
            self.assertEqual((recipe['artifact_kind'], recipe['phase'], row['requires']), ('source', 'source', []))
            self.assertEqual(recipe['parameters']['exact_test'], 'session_close::tests::timeout_leaves_worker_alive_to_complete')
        recovery = [row for row in rows if row['id'] == 'R03']
        bsd_operations = {'freebsd': 'freebsd-preferences', 'netbsd': 'netbsd-preferences',
                          'openbsd': 'openbsd-preferences', 'dragonflybsd': 'dragonfly-folder-lifecycle'}
        expected_linux = {linux_worker_loss_key(host, backend): 'linux-folder-recovery'
                          for host in LINUX for backend in ('gocryptfs', 'cryfs', 'cryptomator')}
        expected_bsd = {key: operation for host, operation in bsd_operations.items()
                        for key in bsd_macos_worker_loss_keys(host)}
        expected = expected_linux | expected_bsd
        self.assertEqual({row['key'] for row in recovery}, set(expected))
        for row in recovery:
            recipe = catalog['recipes'][row['recipe_sha256']]
            self.assertEqual(recipe['operation'], expected[row['key']])
            self.assertEqual(row['requires'][0].split('/')[:2], [row['host'], 'B05'])
        closes = [row for row in rows if row['id'] == 'R04']
        self.assertEqual({row['key'] for row in closes},
                         {f'{host}/R04/luks/btrfs/inner/file/mixed/cli/passphrase/aes/default' for host in LINUX}
                         | {'freebsd/R04/geli/ufs2/container/file/mixed/cli/passphrase/aes/default',
                            'netbsd/R04/cgd/ufs2/container/file/mixed/cli/passphrase/aes/default',
                            'openbsd/R04/softraid/ufs2/container/file/mixed/cli/passphrase/aes/default',
                            'dragonflybsd/R04/luks1/ufs1/container/file/mixed/cli/passphrase/aes/default'})
        for row in closes:
            recipe = catalog['recipes'][row['recipe_sha256']]
            self.assertEqual(recipe['operation'], 'cli-storage')
            self.assertEqual(row['requires'][0].split('/')[:2], [row['host'], 'B05'])
            checks = {check['id'] for check in recipe['assertions']}
            self.assertIn('configured-source-protected', checks)
            capabilities = {'kernel.module.dm_crypt', 'kernel.module.btrfs'} if row['host'] in LINUX else set()
            if row['host'] == 'openbsd':
                capabilities = {'setting.openbsd.memory-maps'}
                self.assertNotIn('created-backend-match', checks)
                self.assertIn('open-write-source-chain-match', checks)
            self.assertEqual(required_capabilities(recipe), capabilities)
        handoff = [row for row in rows if row['id'] == 'R06']
        profiles = {host: 'luks/btrfs' for host in LINUX} | {
            'freebsd': 'geli/ufs2', 'netbsd': 'cgd/ufs2', 'openbsd': 'softraid/ufs2', 'dragonflybsd': 'luks1/ufs1'}
        self.assertEqual({row['key'] for row in handoff},
                         {f'{host}/R06/{profile}/container/file/mixed/cli-desktop-cli/passphrase/aes/x11-default'
                          for host, profile in profiles.items()})
        for row in handoff:
            recipe = catalog['recipes'][row['recipe_sha256']]
            self.assertEqual(recipe['operation'], 'desktop-storage')
            self.assertIn('frontend-handoff-bound', row['assertions'])
            capabilities = {'kernel.module.dm_crypt', 'kernel.module.btrfs'} if row['host'] in LINUX else set()
            if row['host'] == 'openbsd':
                capabilities = {'setting.openbsd.memory-maps'}
            self.assertEqual(required_capabilities(recipe), capabilities)
        preferences = [row for row in rows if row['id'] == 'R02']
        self.assertEqual(len(preferences), 9)
        self.assertEqual({row['host'] for row in preferences}, {'dragonflybsd', 'freebsd', 'netbsd', 'openbsd'})
        [netbsd] = [row for row in preferences if row['host'] == 'netbsd']
        self.assertEqual(netbsd['key'], 'netbsd/R02/cryfs/ufs2/backing/file-backed-dir/mixed/cli/passphrase/none/default')
        self.assertEqual(required_capabilities(catalog['recipes'][netbsd['recipe_sha256']]), {'host.netbsd-fuse'})
        [openbsd] = [row for row in preferences if row['host'] == 'openbsd']
        self.assertEqual(openbsd['key'], 'openbsd/R02/cryfs/ufs2/backing/file-backed-dir/mixed/cli/passphrase/none/default')
        self.assertEqual(required_capabilities(catalog['recipes'][openbsd['recipe_sha256']]), {'setting.openbsd.memory-maps'})
        dragonfly = [row for row in preferences if row['host'] == 'dragonflybsd']
        self.assertEqual({row['key'] for row in dragonfly},
                         {f'dragonflybsd/R02/{engine}/hammer2/backing/file-backed-dir/mixed/cli/passphrase/none/default'
                          for engine in ('gocryptfs', 'cryfs', 'cryptomator')})
        for row in dragonfly:
            self.assertEqual(required_capabilities(catalog['recipes'][row['recipe_sha256']]),
                             {'fuse.device-access', 'setting.dragonfly.stock-fuse'})
        credentials = [row for row in rows if row['id'] == 'R07']
        self.assertEqual([row['host'] for row in credentials], hosts)
        for row in credentials:
            self.assertEqual(row['key'].split('/')[2], 'cryfs')
            self.assertEqual(row['requires'][0].split('/')[:2], [row['host'], 'B05'])
            recipe = catalog['recipes'][row['recipe_sha256']]
            self.assertEqual(recipe['parameters']['terminal_input'], 'passphrase-entry')
            self.assertIn('cancelled-create-publication-absent', row['assertions'])
        keyfiles = [row for row in rows if row['id'] == 'R08']
        self.assertEqual({row['key'] for row in keyfiles},
                         {f'{host}/R08/{backend}/btrfs/inner/file/mixed/cli/keyfile/aes/default'
                          for host in LINUX for backend in ('luks', 'luks1', 'veracrypt')}
                         | {'freebsd/R08/geli/ufs2/inner/file/mixed/cli/keyfile/aes/default',
                            'dragonflybsd/R08/luks1/ufs1/inner/file/mixed/cli/keyfile/aes/default',
                            'freebsd/R08/veracrypt/ufs2/inner/file/mixed/cli/keyfile/aes/default',
                            'openbsd/R08/veracrypt/ufs2/inner/file/mixed/cli/keyfile/aes/default',
                            'dragonflybsd/R08/veracrypt/hammer2/inner/file/mixed/cli/keyfile/aes/default'})
        for row in keyfiles:
            self.assertIn('changed-keyfile-ciphertext-stable', row['assertions'])
            capabilities = {'kernel.module.dm_crypt', 'kernel.module.btrfs'} if row['host'] in LINUX else set()
            if row['host'] not in LINUX and row['key'].split('/')[2] == 'veracrypt':
                capabilities = {'freebsd': {'fuse.device-access'}, 'openbsd': {'setting.openbsd.memory-maps'},
                                'dragonflybsd': {'setting.dragonfly.device-mapper'}}[row['host']]
            self.assertEqual(required_capabilities(catalog['recipes'][row['recipe_sha256']]),
                             capabilities)
        self.assertEqual(len(rows), 9 * len(hosts) + len(sqlite_hosts) + len(recovery) + len(closes)
                         + len(preferences) + len(handoff) + len(credentials) + len(keyfiles))
        registered['freebsd'].remove('sqlite-profile')
        with self.assertRaisesRegex(ValueError, 'sqlite-profile'):
            development_catalog(hosts, '1' * 64, registered, suite='regression')
        _, mac = development_catalog(['macos'], '1' * 64, registered, suite='regression')
        self.assertEqual([row['id'] for row in mac if row['id'].startswith('R')], ['R06'])

    def test_ufs2_selection_freezes_each_assigned_route_per_linux_host(self):
        registry = {host: supported_operations(host) for host in HOST_IDS}
        catalog, rows = development_catalog(sorted(LINUX), "1" * 64, registry, suite="linux-ufs2-namespace")
        self.assertEqual(catalog["kind"], "ufs2-namespace-pilot")
        self.assertEqual(len(rows), 18 * len(LINUX))
        routes = {row["key"] for row in rows if row["id"] in {"L05", "V01"}}
        self.assertEqual(routes, {f'{host}/{identifier}/{backend}/ufs2/inner/file/mixed/cli/passphrase/aes/default'
                                  for host in LINUX
                                  for identifier, backend in (('L05', 'luks'), ('V01', 'luks'), ('V01', 'luks1'), ('V01', 'veracrypt'))}
                         | {f'{host}/L05/{backend}/ufs2/backing/file-backed-dir/mixed/cli/passphrase/none/default'
                            for host in LINUX for backend in ('cryfs', 'gocryptfs', 'cryptomator')}
                         | {f'{host}/V01/{backend}/ufs2/inner/device/mixed/cli/passphrase/aes/default'
                            for host in LINUX for backend in ('luks', 'luks1', 'veracrypt')})
        for row in rows:
            if '/inner/device/' in row['key']:
                recipe = catalog['recipes'][row['recipe_sha256']]
                self.assertEqual(required_capabilities(recipe), {'kernel.module.dm_crypt', 'kernel.module.fuse', 'host.linux-ufs2'})
                self.assertIn('corrected-ufs2-driver-match', row['assertions'])
                self.assertIn('close-verify-native-resources-released', row['assertions'])
                if '/V01/veracrypt/' in row['key']:
                    self.assertIn('invalid-private-creator-library-manifest', recipe['parameters']['private_diagnostics']['create'])
        with self.assertRaisesRegex(ValueError, "requires Linux hosts"):
            development_catalog(["openbsd"], "1" * 64, registry, suite="linux-ufs2-namespace")

    def test_hammer2_selection_freezes_the_native_driver_and_formatter(self):
        from lurker_lab.suites.qualification_scope import DIRECTORY_ENGINES

        registry = {host: supported_operations(host) for host in HOST_IDS}
        catalog, rows = development_catalog(sorted(LINUX), '1' * 64, registry, suite='linux-hammer2')
        routes = [row for row in rows if row['id'] == 'V01']
        self.assertEqual({row['key'] for row in routes}, {
            f'{host}/V01/{backend}/hammer2/inner/{source}/mixed/cli/passphrase/aes/default'
            for host in LINUX for backend in ('luks', 'luks1', 'veracrypt')
            for source in ('file', 'device')
        })
        for row in routes:
            recipe = catalog['recipes'][row['recipe_sha256']]
            self.assertEqual(required_capabilities(recipe), {'kernel.module.dm_crypt', 'kernel.module.hammer2'})
            self.assertIn('hammer2-formatter-ready', row['assertions'])
        directories = [row for row in rows if row['id'] == 'V02']
        self.assertEqual({row['key'] for row in directories}, {
            f'{host}/V02/{backend}/hammer2/backing/file-backed-dir/mixed/cli/passphrase/none/default'
            for host in LINUX for backend in DIRECTORY_ENGINES
        })
        for row in directories:
            recipe = catalog['recipes'][row['recipe_sha256']]
            self.assertEqual(required_capabilities(recipe), {'fuse.device-access', 'kernel.module.hammer2'})
            self.assertIn('hammer2-formatter-ready', row['assertions'])
        with self.assertRaisesRegex(ValueError, 'requires Linux hosts'):
            development_catalog(['dragonflybsd'], '1' * 64, registry, suite='linux-hammer2')

    def test_linux_openzfs_cases_require_the_native_driver_and_tools(self):
        from lurker_lab.suites.qualification_scope import DIRECTORY_ENGINES

        registry = {host: supported_operations(host) for host in LINUX}
        catalog, rows = development_catalog(sorted(LINUX), '1' * 64, registry, suite='linux-zfs')
        routes = [row for row in rows if row['id'] == 'V01']
        self.assertEqual({row['key'] for row in routes}, {
            f'{host}/V01/{backend}/zfs/inner/{source}/mixed/cli/passphrase/aes/default'
            for host in LINUX for backend in ('luks', 'luks1', 'veracrypt')
            for source in ('file', 'device')
        })
        for row in routes:
            recipe = catalog['recipes'][row['recipe_sha256']]
            self.assertEqual(required_capabilities(recipe), {'kernel.module.dm_crypt', 'kernel.module.zfs'})
            self.assertLess(row['assertions'].index('native-openzfs-tools-ready'), row['assertions'].index('pinned-inputs-match'))
        directories = [row for row in rows if row['id'] == 'V02']
        self.assertEqual({row['key'] for row in directories}, {
            f'{host}/V02/{backend}/zfs/backing/file-backed-dir/mixed/cli/passphrase/none/default'
            for host in LINUX for backend in DIRECTORY_ENGINES
        })
        for row in directories:
            recipe = catalog['recipes'][row['recipe_sha256']]
            self.assertEqual(required_capabilities(recipe), {'fuse.device-access', 'kernel.module.zfs'})
            self.assertLess(row['assertions'].index('native-openzfs-tools-ready'), row['assertions'].index('plain-zfs-backing'))

    def test_linux_apfs_cases_require_the_native_module_and_formatter(self):
        from lurker_lab.suites.qualification_scope import storage_scope_keys

        registry = {host: supported_operations(host) for host in LINUX}
        catalog, rows = development_catalog(sorted(LINUX), '1' * 64, registry, suite='linux-apfs')
        cases = [row for row in rows if row['id'] in ('V01', 'V02')]
        self.assertEqual({row['key'] for row in cases},
                         {key for host in LINUX for key in storage_scope_keys(host) if '/apfs/' in key})
        for row in cases:
            recipe = catalog['recipes'][row['recipe_sha256']]
            driver = 'kernel.module.dm_crypt' if row['id'] == 'V01' else 'fuse.device-access'
            self.assertEqual(required_capabilities(recipe), {'kernel.module.apfs', driver})
            self.assertLess(row['assertions'].index('apfs-formatter-ready'), row['assertions'].index('pinned-inputs-match'))

    def test_linux_keyslot_selection_requires_admitted_luks_variants(self):
        registry = supported_operations("archlinux")
        catalog, rows = development_catalog(["archlinux"], "1" * 64, registry, suite="linux-keyslots")
        value = plan()
        value.update(hosts=["archlinux"], plan=rows)
        round_plan(value)
        self.assertEqual(catalog["kind"], "keyslots-pilot")
        self.assertEqual(len(rows), 12)
        variants = [row for row in rows if row["id"] == "L01"]
        self.assertEqual({(row["key"].split("/")[2], row["key"].split("/")[-1]) for row in variants},
                         {(backend, variant) for backend in ("luks1", "luks")
                          for variant in ("file-header-controls", "mounted-payload")})
        self.assertTrue(all(row["requires"][0].split("/")[:2] == ["archlinux", "B05"] for row in variants))
        with self.assertRaisesRegex(ValueError, "linux-keyslots"):
            development_catalog(["archlinux"], "1" * 64, registry - {"linux-keyslots"}, suite="linux-keyslots")
        with self.assertRaisesRegex(ValueError, "linux-keyslot-payload"):
            development_catalog(["archlinux"], "1" * 64, registry - {"linux-keyslot-payload"}, suite="linux-keyslots")
        with self.assertRaisesRegex(ValueError, "requires Linux"):
            development_catalog(["freebsd"], "1" * 64, supported_operations("freebsd"), suite="linux-keyslots")

    def test_each_host_must_admit_its_own_adapters_before_dispatch(self):
        registry = {host: supported_operations(host) for host in HOST_IDS}
        expected = development_catalog(list(HOST_IDS), "1" * 64, supported_operations("debian") | supported_operations("macos"), suite="implemented")
        self.assertEqual(development_catalog(list(HOST_IDS), "1" * 64, registry, suite="implemented"), expected)
        registry["netbsd"].remove("cms-mixed")
        with self.assertRaisesRegex(ValueError, "cms-mixed"):
            development_catalog(list(HOST_IDS), "1" * 64, registry, suite="implemented")
        registry["netbsd"] = supported_operations("netbsd") - {"release-build"}
        with self.assertRaisesRegex(ValueError, "release-build"):
            development_catalog(list(HOST_IDS), "1" * 64, registry, suite="implemented")
        del registry["netbsd"]
        with self.assertRaisesRegex(ValueError, "not implemented"):
            development_catalog(list(HOST_IDS), "1" * 64, registry, suite="implemented")

    def test_combined_selection_runs_each_file_and_frontend_case_once_per_host(self):
        registered = supported_operations("debian") | supported_operations("macos")
        catalog, rows = development_catalog(list(HOST_IDS), "1" * 64, registered, suite="implemented")
        value = plan()
        value.update(hosts=sorted(HOST_IDS), plan=rows)
        round_plan(value)
        self.assertEqual(catalog["kind"], "implemented-pilot")
        self.assertEqual(len(rows), 361)
        selected = {row["key"] for row in rows}
        expected = set()
        for suite in ("file", "frontend"):
            _, subset = development_catalog(list(HOST_IDS), "1" * 64, registered, suite=suite)
            expected.update(row["key"] for row in subset)
        _, storage = development_catalog(sorted(HOST_IDS), "1" * 64, registered, suite="storage")
        expected.update(row["key"] for row in storage)
        _, policy = development_catalog(sorted(LINUX), "1" * 64, registered, suite="policy")
        expected.update(row["key"] for row in policy)
        self.assertEqual(selected, expected)
        for host in HOST_IDS:
            self.assertEqual(len([row for row in rows if row["host"] == host]),
                             {'netbsd': 31}.get(host, 35 if host in LINUX else 30))
            self.assertEqual(len([row for row in rows if row["host"] == host and row["id"] == "B05"]), 1)
            self.assertEqual(len([row for row in rows if row["host"] == host and row["id"] == "B06"]), 1)

    def test_frontend_selection_registers_helper_and_credential_cases_on_all_hosts(self):
        catalog, rows = development_catalog(list(HOST_IDS), "1" * 64, supported_operations("debian") | supported_operations("macos"), suite="frontend")
        value = plan()
        value.update(hosts=sorted(HOST_IDS), plan=rows)
        round_plan(value)
        self.assertEqual(catalog["kind"], "frontend-pilot")
        self.assertEqual(len(rows), 143)
        for host in HOST_IDS:
            expected = ["B01", "B02", "B03", "B04", "B05", "B06", "E01", "S01", "S02", "S08"]
            expected.insert(-1, "S05")
            expected.insert(-1, "S06")
            expected.insert(-1, "S07")
            self.assertEqual([row["id"] for row in rows if row["host"] == host], expected)

    def test_missing_unix_desktop_adapter_cannot_silently_remove_s05(self):
        with self.assertRaisesRegex(ValueError, "desktop-smoke"):
            development_catalog(["netbsd"], "1" * 64, supported_operations("netbsd") - {"desktop-smoke"}, suite="frontend")

    def test_s07_requires_the_real_adapter_and_package_dependency(self):
        for host in set(HOST_IDS) - {'macos'}:
            with self.assertRaisesRegex(ValueError, 'desktop-mismatch'):
                development_catalog([host], '1' * 64, supported_operations(host) - {'desktop-mismatch'}, suite='frontend')
            catalog, rows = development_catalog([host], '1' * 64, supported_operations(host), suite='frontend')
            selected = [row for row in rows if row['id'] == 'S07']
            self.assertEqual(len(selected), 1)
            self.assertEqual(selected[0]['requires'][0].split('/')[:2], [host, 'B05'])
            self.assertEqual(catalog['recipes'][selected[0]['recipe_sha256']]['operation'], 'desktop-mismatch')

    def test_s06_requires_its_complete_installed_adapter_and_frozen_storage_inputs(self):
        from lurker_lab.suites.payload_spec import storage_sources
        for host in HOST_IDS:
            with self.assertRaisesRegex(ValueError, 'desktop-storage'):
                development_catalog([host], '1'*64, supported_operations(host) - {'desktop-storage'}, suite='frontend')
            catalog, rows = development_catalog([host], '1'*64, supported_operations(host), suite='frontend')
            selected = [row for row in rows if row['id'] == 'S06']
            self.assertEqual(len(selected), 1)
            self.assertEqual(selected[0]['requires'][0].split('/')[:2], [host, 'B05'])
            recipe = catalog['recipes'][selected[0]['recipe_sha256']]
            self.assertEqual(recipe['operation'], 'desktop-storage')
            self.assertEqual(recipe['parameters']['inputs'], storage_sources())

    def test_storage_selection_requires_the_installed_linux_frontend_operations_and_keeps_b05_dependency(self):
        catalog, rows = development_catalog(sorted(LINUX), "1" * 64, supported_operations("debian"), suite="storage")
        self.assertEqual((catalog["kind"], len(rows)), ("storage-pilot", 60))
        for row in rows:
            if row["id"] in {"S03","S04"}:
                self.assertEqual(row["requires"][0].split("/")[1], "B05")
                self.assertEqual(catalog["recipes"][row["recipe_sha256"]]["operation"], "cli-storage" if row["id"]=="S03" else "helper-storage")
        for operation in ("cli-storage","helper-storage"):
            with self.assertRaisesRegex(ValueError, operation):
                development_catalog(["debian"], "1" * 64, supported_operations("debian") - {operation}, suite="storage")

    def test_mac_storage_selection_freezes_the_two_native_default_frontends(self):
        catalog, rows = development_catalog(['macos'], '1' * 64, supported_operations('macos'), suite='storage')
        selected = {row['id']: catalog['recipes'][row['recipe_sha256']] for row in rows if row['id'] in {'S03', 'S04'}}
        self.assertEqual(set(selected), {'S03', 'S04'})
        for identifier, recipe in selected.items():
            frontend = 'cli' if identifier == 'S03' else 'helper'
            self.assertEqual(recipe['key'], f'macos/{identifier}/apple/apfs/container/file/login-user/{frontend}/passphrase/aes/happy-only')
            self.assertEqual(recipe['requires'][0].split('/')[:2], ['macos', 'B05'])
            self.assertEqual(recipe['parameters']['profile']['logical_image_bytes'], 512 * 1024**2)

    def test_freebsd_storage_selection_keeps_b05_dependencies_and_rejects_missing_native_adapters(self):
        registry = {'freebsd': supported_operations('freebsd')}
        catalog, rows = development_catalog(['freebsd'], '1'*64, registry, suite='storage')
        self.assertEqual((catalog['kind'], len(rows)), ('storage-pilot', 10))
        for identifier in ('S03', 'S04'):
            row = next(row for row in rows if row['id'] == identifier)
            recipe = catalog['recipes'][row['recipe_sha256']]
            self.assertEqual(recipe['parameters']['profile']['system'], 'FreeBSD')
            self.assertEqual(recipe['parameters']['profile']['backend'], 'geli')
            self.assertEqual([key.split('/')[1] for key in row['requires']], ['B05'])
            with self.assertRaisesRegex(ValueError, recipe['operation']):
                development_catalog(['freebsd'], '1'*64, {'freebsd': registry['freebsd'] - {recipe['operation']}}, suite='storage')

    def test_file_selection_includes_every_file_case_and_backend_on_all_eleven_hosts(self):
        catalog, rows = development_catalog(list(reversed(HOST_IDS)), "1" * 64,
                                            supported_operations("debian"), suite="file")
        value = plan()
        value.update(hosts=sorted(HOST_IDS), plan=rows)
        round_plan(value)
        self.assertEqual(catalog["kind"], "file-pilot")
        self.assertEqual(len(rows), 253)
        for host in HOST_IDS:
            selected = [row for row in rows if row["host"] == host]
            self.assertEqual(len(selected), 23)
            self.assertEqual({row["id"] for row in selected},
                             {"B01", "B02", "B03", "B04", "B05", "B06", "S01"} |
                             {"E" + str(number).zfill(2) for number in range(1, 12)})
            for identifier, backends in (("E09", {"age", "gnupg", "openssl"}),
                                         ("E10", {"age", "gnupg", "openssl"}),
                                         ("E11", {"gnupg", "openssl"})):
                self.assertEqual({row["key"].split("/")[2] for row in selected if row["id"] == identifier}, backends)
        for row in rows:
            recipe = catalog["recipes"][row["recipe_sha256"]]
            self.assertEqual(hashlib.sha256(json_bytes(recipe)).hexdigest(), row["recipe_sha256"])
            if row["suite"] == "file":
                self.assertEqual(len(row["requires"]), 1)
                self.assertEqual(row["requires"][0].split("/")[1], "B05")

    def test_policy_selection_keeps_four_file_variants_and_one_owned_device_per_linux_host(self):
        catalog, rows = development_catalog(sorted(LINUX), "1" * 64, supported_operations("debian"), suite="policy")
        self.assertEqual((catalog["kind"], len(rows)), ("policy-pilot", 78))
        selected = [catalog["recipes"][row["recipe_sha256"]] for row in rows if row["id"] == "L08"]
        self.assertEqual(len(selected), 30)
        files=[recipe for recipe in selected if recipe['parameters']['source']=='file']
        devices=[recipe for recipe in selected if recipe['parameters']['source']=='device']
        self.assertEqual({recipe["parameters"]["filesystem"] for recipe in files}, {"apfs", "ufs2", "hammer2", "zfs"})
        self.assertEqual(len(files),24);self.assertEqual({recipe['host'] for recipe in devices},LINUX)
        self.assertTrue(all(recipe['parameters']['force'] and not recipe['parameters']['physical_device_credit'] for recipe in devices))
        with self.assertRaisesRegex(ValueError, "requires Linux"):
            development_catalog(["macos"], "1" * 64, supported_operations("macos"), suite="policy")
        with self.assertRaisesRegex(ValueError, "linux-create-policy"):
            development_catalog(["debian"], "1" * 64, supported_operations("debian") - {"linux-create-policy"}, suite="policy")
        with self.assertRaisesRegex(ValueError, 'linux-device-policy'):
            development_catalog(['debian'],'1'*64,supported_operations('debian')-{'linux-device-policy'},suite='policy')

    def test_mac_file_negative_routes_have_distinct_frozen_variants(self):
        catalog, _ = development_catalog(["macos"], "1" * 64, supported_operations("macos"), suite="file")
        for recipe in catalog["recipes"].values():
            if recipe["id"] == "E10":
                self.assertTrue(recipe["parameters"]["negative_tests_permitted"])
                self.assertTrue(recipe["key"].endswith("/default"))
            elif recipe["id"] == "E11":
                self.assertFalse(recipe["parameters"]["negative_tests_permitted"])
                self.assertTrue(recipe["key"].endswith("/negative-policy-blocked"))
            elif recipe["suite"] == "file":
                self.assertTrue(recipe["parameters"]["happy_only"])

    def test_default_selection_preserves_the_existing_fixed_pilot(self):
        registered = supported_operations("debian")
        self.assertEqual(development_catalog(["debian"], "1" * 64, registered),
                         pilot_catalog(["debian"], "1" * 64, registered))

    def test_unknown_selection_and_missing_file_adapter_fail_before_dispatch(self):
        for suite, registered in (("unknown", supported_operations("debian")),
                                  ("file", supported_operations("debian") - {"cms-mixed"})):
            with self.subTest(suite=suite), self.assertRaises(ValueError):
                development_catalog(["debian"], "1" * 64, registered, suite=suite)


if __name__ == "__main__":
    unittest.main()
