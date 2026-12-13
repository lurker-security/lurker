from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.operations import execute_case, supported_operations


class NativeOperationAdmissionTests(unittest.TestCase):
    def test_fedora_and_gentoo_release_check_the_selected_backend_prerequisites(self):
        from lurker_lab.suites.catalog import pilot_recipes
        from lurker_lab.suites.worker import required_capabilities

        for host, java in (('fedora', set()), ('gentoo', {'sdk.java-runtime-image'})):
            with self.subTest(host=host):
                recipes = {recipe['id']: recipe for recipe in pilot_recipes(host, 'a'*64)}
                self.assertEqual(required_capabilities(recipes['B04']), {'build.prerequisites', 'sdk.go-runtime-license'} | java)
                no_gocryptfs = recipes['B04'] | {'parameters': {'backends': ['cryfs', 'cryptomator']}}
                self.assertEqual(required_capabilities(no_gocryptfs), {'build.prerequisites'} | java)
                no_cryptomator = recipes['B04'] | {'parameters': {'backends': ['cryfs', 'gocryptfs']}}
                self.assertEqual(required_capabilities(no_cryptomator), {'build.prerequisites', 'sdk.go-runtime-license'})
                self.assertEqual(required_capabilities(recipes['B01']), set())
        debian = next(recipe for recipe in pilot_recipes('debian', 'a'*64) if recipe['id'] == 'B04')
        self.assertEqual(required_capabilities(debian), {'build.prerequisites'})

    def test_scope_admits_only_implemented_native_package_adapters(self):
        debian = supported_operations("debian")
        linux_common = debian - {"debian-ufs2-helper"}
        self.assertEqual(len(debian), 54)
        self.assertIn("debian-ufs2-helper", debian)
        self.assertIn("linux-luks-device", linux_common)
        self.assertIn("credential-smoke", linux_common)
        self.assertEqual(supported_operations("ubuntu"), linux_common)
        freebsd_storage = {"freebsd-geli-partition-storage", "freebsd-guardian-storage",
                           "freebsd-veracrypt-partition-storage", "freebsd-geli-reboot"}
        veracrypt_reboot = {"bsd-veracrypt-reboot"}
        self.assertEqual(supported_operations("freebsd"),
                         (linux_common - {"linux-create-policy", "linux-device-policy",
                                          "linux-keyslots", "linux-keyslot-payload", "linux-cross-mode",
                                          "linux-ufs1-file", "linux-ufs2-namespace", "linux-tagged-mount", "wayland-desktop", "linux-create-refusal",
                                          "linux-luks-device", "linux-luks-metadata", "linux-veracrypt-metadata", "linux-storage-reboot",
                                          "linux-directory-reboot",
                                          "linux-folder-recovery", "linux-preferences",
                                          "linux-directory-lifecycle", "linux-directory-refusal", "linux-directory-wrong-credential",
                                          "linux-directory-duplicate", "linux-directory-busy-close", "linux-directory-create-profile",
                                          "linux-userspace-veracrypt-file", "linux-userspace-veracrypt-refusal"})
                         | {"freebsd-geli-profile", "freebsd-reader-import", "freebsd-pefs-ufs2", "freebsd-cryfs-backing",
                            "freebsd-cryptomator-busy", "freebsd-guardian-file", "freebsd-guardian-device", "freebsd-preferences",
                            "bsd-veracrypt-keyfile", "bsd-veracrypt-refusal", "bsd-veracrypt-profile", "bsd-file-destination-refusal",
                            "freebsd-directory-reboot"}
                         | freebsd_storage | veracrypt_reboot)
        bsd_base = supported_operations("freebsd") - {"cli-storage", "helper-storage", "sqlite-profile",
                                                       "freebsd-geli-profile", "freebsd-reader-import", "freebsd-pefs-ufs2", "freebsd-cryfs-backing",
                                                       "freebsd-cryptomator-busy", "freebsd-guardian-file", "freebsd-guardian-device",
                                                       "storage-option-refusal", "freebsd-preferences", "bsd-veracrypt-keyfile",
                                                       "bsd-veracrypt-refusal", "bsd-veracrypt-profile",
                                                       "freebsd-directory-reboot"} - freebsd_storage - veracrypt_reboot
        self.assertEqual(supported_operations("dragonflybsd"),
                         bsd_base | {"dragonfly-go-abi", "cli-storage", "helper-storage", "sqlite-profile", "dragonfly-preferences",
                                     "bsd-veracrypt-keyfile", "bsd-veracrypt-refusal", "bsd-veracrypt-profile", "storage-option-refusal",
                                     "dragonfly-luks1-profile", "dragonfly-luks1-partition", "dragonfly-fat32-exchange",
                                     "dragonfly-go-replacement", "dragonfly-folder-lifecycle", "dragonfly-storage-reboot",
                                     "dragonfly-directory-reboot", "dragonfly-combined-reboot"} | veracrypt_reboot)
        self.assertEqual(supported_operations("fedora"), linux_common | {"fedora-ufs2-namespace"})
        self.assertEqual(supported_operations("opensuse"), linux_common)
        self.assertEqual(supported_operations("archlinux"), linux_common)
        self.assertEqual(supported_operations("gentoo"), linux_common | {"gentoo-ufs1-device"})
        self.assertEqual(supported_operations("netbsd"),
                         bsd_base | {"cli-storage", "helper-storage", "sqlite-profile", "netbsd-cgd-metadata", "netbsd-cryfs-mapping",
                                     "netbsd-cgd-partition", "netbsd-preferences", "netbsd-storage-reboot", "netbsd-directory-reboot",
                                     "storage-option-refusal"})
        self.assertEqual(supported_operations("openbsd"),
                         bsd_base | {"openbsd-cryfs-authorization", "openbsd-reader-import", "cli-storage",
                                     "helper-storage", "sqlite-profile", "openbsd-preferences", "bsd-veracrypt-keyfile",
                                     "bsd-veracrypt-refusal", "bsd-veracrypt-profile", "openbsd-softraid-metadata",
                                     "openbsd-raid1c-metadata", "openbsd-raid1c-refusal", "openbsd-crypto-device", "openbsd-raid1c-device",
                                     "openbsd-storage-reboot", "openbsd-directory-reboot", "openbsd-raid1c-reboot",
                                     "storage-option-refusal"} | veracrypt_reboot)
        self.assertIn("release-build", supported_operations("macos"))
        self.assertEqual(supported_operations("macos"),
                         (bsd_base - {"desktop-smoke", "desktop-mismatch", "bsd-file-destination-refusal", "guest-reboot-policy"}) | {"macos-desktop-smoke", "macos-native-image", "macos-image-storage", "macos-native-reopen",
                                                            "storage-option-refusal", "macos-native-guardian",
                                                            "macos-ufs2-rename", "macos-device-policy", "macos-directory-backing",
                                                        "macos-preferences", "macos-directory-storage", "macos-veracrypt-storage", "macos-ext4-storage",
                                                        "macos-partition-storage",
                                                        "macos-veracrypt-keyfile", "macos-veracrypt-profile", "cli-storage",
                                                            "helper-storage", "sqlite-profile", "macos-desktop-mismatch-policy"})
        with self.assertRaisesRegex(ValueError, "unknown native"):
            supported_operations("unknown")

    def test_package_assignment_cannot_dispatch_source_build_or_legacy_install(self):
        context = {"assignment": {}, "inputs": None, "identity": SimpleNamespace(host_id="debian"), "state": {}}
        for operation in ("workspace-check", "workspace-tests", "script-tests", "release-build", "package-install"):
            with self.subTest(operation=operation), self.assertRaisesRegex(ValueError, "package QA cannot dispatch"):
                execute_case(SimpleNamespace(recipe={"operation": operation}), context)

    def test_unsupported_native_action_is_rejected_before_calling_a_builder(self):
        case = SimpleNamespace(recipe={"operation": "unimplemented-native-operation"})
        context = {"inputs": None, "identity": SimpleNamespace(host_id="openbsd"), "state": {}}
        with patch("lurker_lab.build.release.build_unix", side_effect=AssertionError("must not dispatch")):
            with self.assertRaisesRegex(ValueError, "not implemented"):
                execute_case(case, context)

    def test_macos_partition_storage_dispatches_with_its_archive_and_lock(self):
        case = SimpleNamespace(recipe={"operation": "macos-partition-storage"})
        context = {"inputs": Mock(), "identity": SimpleNamespace(host_id="macos"), "state": {},
                   "archive": Mock(), "lock": Mock()}
        with patch("lurker_lab.suites.operations.macos_partition_storage_case") as execute:
            execute_case(case, context)
        execute.assert_called_once_with(case, context["inputs"], context["identity"], context["state"],
                                        context["archive"], context["lock"])

    def test_linux_directory_lifecycle_dispatches_with_the_original_lock_and_fixtures(self):
        from lurker_lab.suites.linux_directory_lifecycle import linux_directory_lifecycle_recipe

        case = SimpleNamespace(recipe=linux_directory_lifecycle_recipe('debian', 'cryfs', 'ext4'))
        context = {'inputs': object(), 'identity': SimpleNamespace(host_id='debian'), 'state': {},
                   'archive': object(), 'lock': object()}
        with patch('lurker_lab.suites.operations.linux_directory_lifecycle_case') as native:
            self.assertIs(execute_case(case, context), native.return_value)
            native.assert_called_once_with(case, context['inputs'], context['identity'], context['state'],
                                           context['lock'], context['archive'])

    def test_macos_fuse_reopen_dispatches_with_the_native_mount_compiler(self):
        from lurker_lab.suites.macos_fuse_reopen import BACKENDS, macos_fuse_reopen_recipe
        from lurker_lab.suites.worker import required_tools

        context = {'inputs': object(), 'identity': SimpleNamespace(host_id='macos'), 'state': {}, 'archive': object()}
        for backend in BACKENDS:
            with self.subTest(backend=backend):
                case = SimpleNamespace(recipe=macos_fuse_reopen_recipe(backend))
                self.assertEqual(required_tools(case.recipe), {'python', 'cc'})
                with patch('lurker_lab.suites.operations.macos_fuse_reopen_case') as worker:
                    self.assertIs(execute_case(case, context), worker.return_value)
                    worker.assert_called_once_with(case, context['inputs'], context['identity'], context['state'], context['archive'])

    def test_btrfs_v01_requires_both_filesystem_and_encryption_modules(self):
        from lurker_lab.suites.linux_btrfs_recipe import linux_btrfs_recipe
        from lurker_lab.suites.worker import required_capabilities

        self.assertEqual(required_capabilities(linux_btrfs_recipe("debian")),
                         {"kernel.module.btrfs", "kernel.module.dm_crypt"})

    def test_distribution_storage_dispatches_only_the_assigned_routes_and_capabilities(self):
        from lurker_lab.suites.storage_recipe import storage_case_recipe
        from lurker_lab.suites.worker import required_capabilities, required_tools

        for host, identifier in (("debian", "D02"), ("fedora", "D04"), ("ubuntu", "D03"), ("archlinux", "D01")):
            case = SimpleNamespace(recipe=storage_case_recipe(host, identifier))
            context = {"inputs": object(), "identity": SimpleNamespace(host_id=host),
                       "state": {}, "archive": object(), "lock": object()}
            capabilities = ({"host.linux-ufs2", "kernel.module.fuse"} if identifier in {"D02", "D04"}
                            else {"kernel.module.ufs"})
            self.assertEqual(required_capabilities(case.recipe), capabilities | {"kernel.module.dm_crypt"})
            self.assertEqual(required_tools(case.recipe), {"python", "cc"})
            with patch("lurker_lab.suites.operations.linux_storage_smoke", return_value="submitted") as worker:
                self.assertEqual(execute_case(case, context), "submitted")
                worker.assert_called_once_with(case, context["inputs"], context["identity"], context["state"],
                                               context["archive"], context["lock"])
                context["identity"].host_id = "macos"
                with self.assertRaisesRegex(ValueError, "not implemented"):
                    execute_case(case, context)

    def test_desktop_mismatch_keeps_original_lock_and_requires_native_build_tools(self):
        from lurker_lab.suites.catalog import LINUX
        from lurker_lab.suites.desktop_mismatch_recipe import desktop_mismatch_recipe
        from lurker_lab.suites.worker import required_tools
        for host in LINUX | {'freebsd', 'netbsd', 'openbsd', 'dragonflybsd'}:
            case = SimpleNamespace(recipe=desktop_mismatch_recipe(host))
            context = {'inputs': object(), 'identity': SimpleNamespace(host_id=host), 'state': {}, 'lock': object()}
            with patch('lurker_lab.suites.operations.desktop_mismatch', return_value='fixed-flow') as native:
                self.assertEqual(execute_case(case, context), 'fixed-flow')
                native.assert_called_once_with(case, context['inputs'], context['identity'], context['state'], context['lock'])
            self.assertEqual(required_tools(case.recipe), {'python', 'cc'})
        self.assertNotIn('desktop-mismatch', supported_operations('macos'))

    def test_shared_mac_s07_records_policy_without_launching_the_desktop(self):
        from lurker_lab.suites.cases import CaseBlocked
        from lurker_lab.suites.desktop_mismatch_recipe import macos_desktop_mismatch_recipe

        recipe = macos_desktop_mismatch_recipe()
        identity = SimpleNamespace(host_id='macos', system='Darwin')
        context = {'inputs': None, 'identity': identity, 'state': {}}
        with (patch('lurker_lab.suites.desktop_mismatch.platform.system', return_value='Darwin'),
              patch('lurker_lab.suites.desktop_mismatch.installed_desktop') as launch,
              patch('lurker_lab.suites.desktop_mismatch.desktop_prerequisites') as display):
            case = SimpleNamespace(recipe=recipe, planned={'key': recipe['key']}, block=Mock(side_effect=CaseBlocked))
            with self.assertRaises(CaseBlocked):
                execute_case(case, context)
            case.block.assert_called_once_with('setup', {'capability': 'intentional-negative-desktop-tests',
                                                        'policy': 'physical-mac-happy-only'})
            launch.assert_not_called()
            display.assert_not_called()
            identity.host_id = 'freebsd'
            with self.assertRaisesRegex(ValueError, 'not implemented'):
                execute_case(case, context)

    def test_l05_uses_the_bound_luks2_storage_adapter_and_fuse_capabilities(self):
        from lurker_lab.suites.catalog import LINUX
        from lurker_lab.suites.storage_recipe import storage_case_recipe
        from lurker_lab.suites.worker import required_capabilities, required_tools

        for host in LINUX:
            case = SimpleNamespace(recipe=storage_case_recipe(host, "L05"))
            context = {"inputs": object(), "identity": SimpleNamespace(host_id=host),
                       "state": {}, "archive": object(), "lock": object()}
            self.assertEqual(required_capabilities(case.recipe),
                             {"kernel.module.dm_crypt", "kernel.module.fuse", "host.linux-ufs2"})
            self.assertEqual(required_tools(case.recipe), {"python", "cc"})
            with patch("lurker_lab.suites.operations.linux_storage_smoke") as native:
                execute_case(case, context)
                native.assert_called_once_with(case, context["inputs"], context["identity"], context["state"],
                                               context["archive"], context["lock"])

    def test_linux_storage_frontends_dispatch_keeps_its_frozen_inputs_and_original_lock(self):
        from lurker_lab.suites.catalog import LINUX
        from lurker_lab.suites.storage_recipe import storage_case_recipe
        from lurker_lab.suites.worker import required_capabilities
        for host in LINUX:
            for identifier in ("S03","S04","R01"):
                case = SimpleNamespace(recipe=storage_case_recipe(host, identifier))
                context = {"inputs": object(), "identity": SimpleNamespace(host_id=host), "state": {},
                           "archive": "/private/frozen-inputs", "lock": object()}
                with patch("lurker_lab.suites.operations.linux_storage_smoke", return_value="storage") as native:
                    self.assertEqual(execute_case(case, context), "storage")
                native.assert_called_once_with(case, context["inputs"], context["identity"], context["state"],
                                               context["archive"], context["lock"])
                self.assertEqual(required_capabilities(case.recipe), {"kernel.module.dm_crypt"})

    def test_bsd_storage_dispatch_uses_native_adapter_and_no_linux_module_capability(self):
        from lurker_lab.suites.storage_recipe import storage_case_recipe
        from lurker_lab.suites.worker import required_capabilities, required_tools
        for host in ('freebsd', 'netbsd', 'openbsd', 'dragonflybsd'):
            for identifier in ('S03', 'S04', 'R01', 'R04'):
                case = SimpleNamespace(recipe=storage_case_recipe(host, identifier))
                context = {'inputs': object(), 'identity': SimpleNamespace(host_id=host), 'state': {},
                           'archive': '/frozen/inputs', 'lock': object()}
                name = 'installed_storage_smoke' if host in {'openbsd', 'dragonflybsd'} else f'{host}_storage_smoke'
                adapter = 'lurker_lab.suites.operations.' + name
                with (patch(adapter, return_value='native') as native,
                      patch('lurker_lab.suites.operations.linux_storage_smoke', side_effect=AssertionError('wrong OS adapter'))):
                    self.assertEqual(execute_case(case, context), 'native')
                native.assert_called_once_with(case, context['inputs'], context['identity'], context['state'],
                                               context['archive'], context['lock'])
                self.assertEqual(required_capabilities(case.recipe), {'setting.openbsd.memory-maps'} if host == 'openbsd' else set())
                self.assertEqual(required_tools(case.recipe), {'python', 'cc'})
        for identifier in ('S03', 'S04', 'R01'):
            case = SimpleNamespace(recipe=storage_case_recipe('macos', identifier))
            context = {'inputs': object(), 'identity': SimpleNamespace(host_id='macos'), 'state': {},
                       'archive': '/frozen/inputs', 'lock': object()}
            with patch('lurker_lab.suites.operations.macos_storage_smoke', return_value='native') as native:
                self.assertEqual(execute_case(case, context), 'native')
            native.assert_called_once_with(case, context['inputs'], context['identity'], context['state'],
                                           context['archive'], context['lock'])
            self.assertEqual(required_capabilities(case.recipe), set())
            self.assertEqual(required_tools(case.recipe), {'python'})

    def test_desktop_storage_requires_its_native_tools_capability_inputs_and_original_lock(self):
        from lurker_lab.suites.catalog import LINUX
        from lurker_lab.suites.desktop_storage_recipe import desktop_storage_recipe
        from lurker_lab.suites.worker import required_capabilities, required_tools
        for host in LINUX | {'freebsd', 'netbsd', 'openbsd', 'dragonflybsd'}:
            case = SimpleNamespace(recipe=desktop_storage_recipe(host))
            context = {'inputs': object(), 'identity': SimpleNamespace(host_id=host), 'state': {},
                       'archive': '/frozen/inputs', 'lock': object()}
            with patch('lurker_lab.suites.operations.desktop_storage', return_value='desktop') as native:
                self.assertEqual(execute_case(case, context), 'desktop')
                native.assert_called_once_with(case, context['inputs'], context['identity'], context['state'],
                                               context['archive'], context['lock'])
            self.assertEqual(required_tools(case.recipe), {'python', 'cc'})
            capabilities = {'kernel.module.dm_crypt'} if host in LINUX else set()
            if host == 'openbsd':
                capabilities = {'setting.openbsd.memory-maps'}
            self.assertEqual(required_capabilities(case.recipe), capabilities)

    def test_mac_desktop_storage_uses_only_its_native_adapter(self):
        from lurker_lab.suites.desktop_storage_recipe import desktop_handoff_recipe, desktop_storage_recipe
        from lurker_lab.suites.worker import required_capabilities, required_tools
        self.assertIn('desktop-storage', supported_operations('macos'))
        context = {'inputs': object(), 'identity': SimpleNamespace(host_id='macos'), 'state': {},
                   'archive': '/frozen/inputs', 'lock': object()}
        for factory in (desktop_storage_recipe, desktop_handoff_recipe):
            case = SimpleNamespace(recipe=factory('macos'))
            with patch('lurker_lab.suites.operations.macos_desktop_storage') as native:
                execute_case(case, context)
                native.assert_called_once_with(case, context['inputs'], context['identity'], context['state'],
                                               context['archive'], context['lock'])
            self.assertEqual(required_tools(case.recipe), {'python'})
            self.assertEqual(required_capabilities(case.recipe), {'macos.xcode-tools'})

    def test_helper_storage_requires_the_same_native_crypto_capability_as_cli_storage(self):
        from lurker_lab.suites.worker import required_capabilities
        from lurker_lab.suites.storage_recipe import storage_smoke_recipe
        from lurker_lab.suites.catalog import LINUX
        for host in LINUX:
            self.assertEqual(required_capabilities(storage_smoke_recipe(host,'S04')),{'kernel.module.dm_crypt'})

    def test_linux_filesystem_refusals_dispatch_only_with_the_host_filesystem_prerequisite(self):
        from lurker_lab.suites.catalog import LINUX
        from lurker_lab.suites.linux_create_policy_recipe import FILESYSTEMS, linux_create_policy_recipe
        from lurker_lab.suites.worker import required_capabilities, required_tools
        for host in LINUX:
            for filesystem in FILESYSTEMS:
                case = SimpleNamespace(recipe=linux_create_policy_recipe(host, filesystem))
                context = {"inputs": object(), "identity": SimpleNamespace(host_id=host), "state": {}}
                with patch("lurker_lab.suites.operations.linux_create_policy", return_value="refused") as native:
                    self.assertEqual(execute_case(case, context), "refused")
                native.assert_called_once_with(case, context["inputs"], context["identity"], context["state"])
                self.assertEqual(required_capabilities(case.recipe), {"host.linux-filesystem"})
                self.assertEqual(required_tools(case.recipe), {"python"})

    def test_linux_device_refusal_keeps_the_original_lock_without_an_unrelated_filesystem_prerequisite(self):
        from lurker_lab.suites.catalog import LINUX
        from lurker_lab.suites.linux_device_policy_recipe import linux_device_policy_recipe
        from lurker_lab.suites.worker import required_capabilities,required_tools
        for host in LINUX:
            case=SimpleNamespace(recipe=linux_device_policy_recipe(host))
            context={'inputs':object(),'identity':SimpleNamespace(host_id=host),'state':{},'lock':object()}
            with patch('lurker_lab.suites.operations.linux_device_policy',return_value='refused') as native:
                self.assertEqual(execute_case(case,context),'refused')
            native.assert_called_once_with(case,context['inputs'],context['identity'],context['state'],context['lock'])
            self.assertEqual(required_capabilities(case.recipe),set())
            self.assertEqual(required_tools(case.recipe),{'python'})

    def test_helper_smoke_dispatches_without_unrelated_file_crypto_tools_on_all_hosts(self):
        from lurker_lab.common.inventory import HOST_IDS
        from lurker_lab.suites.helper_recipe import helper_smoke_recipe
        from lurker_lab.suites.worker import required_capabilities, required_tools
        for host in HOST_IDS:
            recipe = helper_smoke_recipe(host)
            case = SimpleNamespace(recipe=recipe)
            context = {'inputs':object(), 'identity':SimpleNamespace(host_id=host), 'state':{}}
            with patch('lurker_lab.suites.operations.helper_smoke',return_value='native-helper') as native:
                self.assertEqual(execute_case(case,context),'native-helper')
            native.assert_called_once_with(case,context['inputs'],context['identity'],context['state'])
            self.assertEqual(required_tools(recipe),{'python'})
            self.assertEqual(required_capabilities(recipe),set())

    def test_desktop_case_dispatches_on_unix_without_borrowing_a_mac_display_adapter(self):
        from lurker_lab.common.inventory import HOST_IDS
        from lurker_lab.suites.desktop_recipe import desktop_smoke_recipe
        from lurker_lab.suites.worker import required_capabilities, required_tools
        for host in set(HOST_IDS) - {"macos"}:
            recipe = desktop_smoke_recipe(host)
            case = SimpleNamespace(recipe=recipe)
            context = {"inputs": object(), "identity": SimpleNamespace(host_id=host), "state": {}}
            with patch("lurker_lab.suites.operations.desktop_smoke", return_value="native-desktop") as native:
                self.assertEqual(execute_case(case, context), "native-desktop")
            native.assert_called_once_with(case, context["inputs"], context["identity"], context["state"])
            self.assertEqual(required_tools(recipe), {"python", "cc"})
            self.assertEqual(required_capabilities(recipe), set())
        self.assertNotIn("desktop-smoke", supported_operations("macos"))
        recipe = desktop_smoke_recipe("macos")
        case = SimpleNamespace(recipe=recipe)
        context = {"inputs": object(), "identity": SimpleNamespace(host_id="macos"), "state": {}}
        with patch("lurker_lab.suites.operations.macos_desktop_smoke", return_value="native-desktop") as native:
            self.assertEqual(execute_case(case, context), "native-desktop")
        native.assert_called_once_with(case, context["inputs"], context["identity"], context["state"])
        self.assertEqual(required_tools(recipe), {"python"})

    def test_output_backend_variants_do_not_require_unrelated_crypto_capabilities(self):
        from pathlib import Path
        from lurker_lab.common.inventory import HOST_IDS
        from lurker_lab.suites.file_output_recipe import file_output_recipe
        from lurker_lab.suites.worker import required_capabilities, required_tools
        tools = {'age': {'python'}, 'gnupg': {'python', 'gpg'}, 'openssl': {'python', 'openssl'}}
        capabilities = {'age': set(), 'gnupg': {'file.gnupg-passphrase'}, 'openssl': {'file.cms-shared'}}
        for host in HOST_IDS:
            context = {'inputs': object(), 'identity': SimpleNamespace(host_id=host), 'state': {}, 'archive': '/private/inputs'}
            for backend in tools:
                recipe = file_output_recipe(host, backend)
                case = SimpleNamespace(recipe=recipe)
                with patch.dict('lurker_lab.suites.operations.FILE', {'file-output': lambda *args: args}):
                    result = execute_case(case, context)
                self.assertEqual(result, (case, context['inputs'], context['identity'], context['state'],
                                          Path(context['archive']) / 'fixtures' / recipe['parameters']['input']['sha256']))
                self.assertEqual(required_tools(recipe), tools[backend])
                self.assertEqual(required_capabilities(recipe), capabilities[backend])

    def test_truncation_variants_keep_independent_admission_and_report_mac_policy_before_crypto_setup(self):
        from pathlib import Path
        from lurker_lab.common.inventory import HOST_IDS
        from lurker_lab.suites.file_truncated_recipe import file_truncated_recipe
        from lurker_lab.suites.worker import required_capabilities, required_tools
        tools = {'age': {'python'}, 'gnupg': {'python', 'gpg'}, 'openssl': {'python', 'openssl'}}
        capabilities = {'age': set(), 'gnupg': {'file.gnupg-passphrase'}, 'openssl': {'file.cms-shared'}}
        for host in HOST_IDS:
            context = {'inputs': object(), 'identity': SimpleNamespace(host_id=host), 'state': {}, 'archive': '/private/inputs'}
            for backend in tools:
                recipe = file_truncated_recipe(host, backend)
                case = SimpleNamespace(recipe=recipe)
                with patch.dict('lurker_lab.suites.operations.FILE', {'file-truncated': lambda *args: args}):
                    result = execute_case(case, context)
                self.assertEqual(result, (case, context['inputs'], context['identity'], context['state'],
                                          Path(context['archive']) / 'fixtures' / recipe['parameters']['input']['sha256']))
                self.assertEqual(required_tools(recipe), {'python'} if host == 'macos' else tools[backend])
                self.assertEqual(required_capabilities(recipe), set() if host == 'macos' else capabilities[backend])

    def test_missing_backend_variants_pass_the_original_lock_and_require_only_the_retained_basic_tool(self):
        from pathlib import Path
        from lurker_lab.common.inventory import HOST_IDS
        from lurker_lab.suites.catalog import key_for
        from lurker_lab.suites.file_dependencies_recipe import file_dependencies_recipe
        from lurker_lab.suites.worker import required_capabilities, required_tools
        for host in HOST_IDS:
            for missing in ('gnupg', 'openssl'):
                recipe = file_dependencies_recipe(host,missing)
                case = SimpleNamespace(recipe=recipe)
                context = {'inputs':object(),'identity':SimpleNamespace(host_id=host),'state':{},
                           'archive':'/private/inputs','lock':{'token':'a'*32}}
                with patch.dict('lurker_lab.suites.operations.FILE',{'file-dependencies':lambda *args:args}):
                    result = execute_case(case,context)
                self.assertEqual(result,(case,context['inputs'],context['identity'],context['state'],
                    Path('/private/inputs/fixtures')/recipe['parameters']['input']['sha256'],context['lock']))
                self.assertEqual(required_tools(recipe),{'python'} if host=='macos' else {'python','openssl' if missing=='gnupg' else 'gpg'})
                self.assertEqual(required_capabilities(recipe),set())
                self.assertEqual(recipe['requires'],[key_for(host,'B05')])

    def test_file_cases_select_only_their_own_adapter_and_pinned_payload(self):
        from pathlib import Path
        from lurker_lab.suites.worker import required_capabilities, required_tools
        context = {'inputs': object(), 'identity': SimpleNamespace(host_id='debian'), 'state': {}, 'archive': '/private/inputs'}
        expected_tools = {'age-passphrase': {'python'}, 'age-recipients': {'python', 'age', 'age-keygen'},
                          'gpg-passphrase': {'python', 'gpg'}, 'gpg-recipients': {'python', 'gpg'}, 'gpg-mixed': {'python', 'gpg'},
                          'cms-shared': {'python', 'openssl'}, 'cms-recipients': {'python', 'openssl'}, 'cms-mixed': {'python', 'openssl'}}
        expected_capabilities = {'age-passphrase': set(), 'age-recipients': {'file.age-pq'},
                                 'gpg-passphrase': {'file.gnupg-passphrase'}, 'gpg-recipients': {'file.gnupg-pq'},
                                 'gpg-mixed': {'file.gnupg-pq', 'file.gnupg-passphrase'}, 'cms-shared': {'file.cms-shared'},
                                 'cms-recipients': {'file.cms-shared', 'file.cms-mlkem-768', 'file.cms-mlkem-1024'},
                                 'cms-mixed': {'file.cms-shared', 'file.cms-mlkem-768', 'file.cms-mlkem-1024'}}
        for operation in expected_tools:
            case = SimpleNamespace(recipe={'operation': operation, 'parameters': {'input': {'sha256': '1'*64}}})
            with patch.dict('lurker_lab.suites.operations.FILE', {operation: lambda *args: args}):
                result = execute_case(case, context)
            self.assertEqual(result, (case, context['inputs'], context['identity'], context['state'], Path('/private/inputs/fixtures') / ('1'*64)))
            self.assertEqual(required_tools(case.recipe), expected_tools[operation])
            self.assertEqual(required_capabilities(case.recipe), expected_capabilities[operation])

    def test_mac_release_uses_its_native_distribution_auditor_and_verified_sdk(self):
        case = SimpleNamespace(recipe={"operation": "release-build"})
        context = {"inputs": object(), "identity": SimpleNamespace(host_id="macos"), "state": {},
                   "roots": {"cache_root": "/private/lab/cache"}, "assets": {"LICENSE": "frozen source"},
                   "build_runtimes": {"macos-dmg": {"site": "/private/lab/verified-sdk"}}}
        with patch("lurker_lab.build.release.build_unix", side_effect=AssertionError("must use the native Mac adapter")), \
             patch("lurker_lab.build.macos_release.build_macos", return_value="native-mac-control") as native:
            self.assertEqual(execute_case(case, context), "native-mac-control")
            self.assertEqual(native.call_args.args[-2:], (context["assets"], context["build_runtimes"]))

    def test_bsd_package_and_smoke_steps_dispatch_the_native_adapter(self):
        context = {"inputs": object(), "identity": SimpleNamespace(host_id="freebsd"), "state": {}, "lock": {"token": "private control"}}
        for operation, adapter in (("package-install", "install_pkg"), ("package-cycle", "cycle_pkg"), ("cli-smoke", "freebsd_cli_smoke")):
            case = SimpleNamespace(recipe={"operation": operation}, plan_sha256="1" * 64, planned={"key": "frozen-key"})
            with patch("lurker_lab.suites.operations." + adapter, return_value="native-control-result") as native:
                self.assertEqual(execute_case(case, context), "native-control-result")
                native.assert_called_once()

    def test_mac_package_and_smoke_steps_dispatch_only_the_protected_native_adapter(self):
        context = {"inputs": object(), "identity": SimpleNamespace(host_id="macos"), "state": {}, "lock": {"token": "private control"}}
        for operation, adapter in (("package-install", "install_macos"), ("package-cycle", "cycle_macos"), ("cli-smoke", "macos_cli_smoke")):
            case = SimpleNamespace(recipe={"operation": operation}, plan_sha256="1" * 64, planned={"key": "frozen-key"})
            with patch("lurker_lab.suites.operations." + adapter, return_value="native-control-result") as native:
                self.assertEqual(execute_case(case, context), "native-control-result")
                native.assert_called_once()
                if operation == "package-install":
                    self.assertEqual(native.call_args.args[-1], context["lock"])
                    self.assertRegex(native.call_args.args[-2], r"^[a-f0-9]{32}$")

    def test_dragonfly_reuses_native_pkg_and_selects_its_own_storage_observer(self):
        context = {"inputs": object(), "identity": SimpleNamespace(host_id="dragonflybsd"), "state": {}, "lock": {"token": "private control"}}
        for operation, adapter in (("package-install", "install_pkg"), ("package-cycle", "cycle_pkg"), ("cli-smoke", "dragonfly_cli_smoke")):
            case = SimpleNamespace(recipe={"operation": operation}, plan_sha256="1" * 64, planned={"key": "frozen-key"})
            with patch("lurker_lab.suites.operations." + adapter, return_value="native-control-result") as native:
                self.assertEqual(execute_case(case, context), "native-control-result")
                native.assert_called_once()

    def test_netbsd_selects_its_pkgsrc_lifecycle_and_native_storage_observer(self):
        context = {"inputs": object(), "identity": SimpleNamespace(host_id="netbsd"), "state": {}, "lock": {"token": "inert-control"}}
        for operation, adapter in (("package-install", "install_netbsd"), ("package-cycle", "cycle_netbsd"), ("cli-smoke", "netbsd_cli_smoke")):
            case = SimpleNamespace(recipe={"operation": operation}, plan_sha256="1"*64, planned={"key": "frozen-key"})
            with patch("lurker_lab.suites.operations."+adapter, return_value="native-control") as native:
                self.assertEqual(execute_case(case, context), "native-control")
                native.assert_called_once()
                if operation == "package-install":
                    self.assertEqual(native.call_args.args[-1], context["lock"])
                    self.assertRegex(native.call_args.args[-2], r"^[a-f0-9]{32}$")

    def test_openbsd_selects_its_native_lifecycle_and_storage_observer(self):
        context = {"inputs": object(), "identity": SimpleNamespace(host_id="openbsd"), "state": {}, "lock": {"token": "inert-control"}}
        for operation, adapter in (("package-install", "install_openbsd"), ("package-cycle", "cycle_openbsd"), ("cli-smoke", "openbsd_cli_smoke")):
            case = SimpleNamespace(recipe={"operation": operation}, plan_sha256="1"*64, planned={"key": "frozen-key"})
            with patch("lurker_lab.suites.operations."+adapter, return_value="native-control") as native:
                self.assertEqual(execute_case(case, context), "native-control")
                native.assert_called_once()
                if operation == "package-install":
                    self.assertEqual(native.call_args.args[-1], context["lock"])
                    self.assertRegex(native.call_args.args[-2], r"^[a-f0-9]{32}$")

    def test_rpm_hosts_use_native_rpm_lifecycle_and_shared_linux_smoke(self):
        for host in ("fedora", "opensuse"):
            context = {"inputs": object(), "identity": SimpleNamespace(host_id=host), "state": {}, "assets": {}, "lock": {"token": "inert-control"}}
            for operation, adapter in (("package-install", "install_rpm"), ("package-cycle", "cycle_rpm"), ("cli-smoke", "cli_smoke")):
                case = SimpleNamespace(recipe={"operation": operation}, plan_sha256="1"*64, planned={"key": "frozen-key"})
                with self.subTest(host=host, operation=operation), patch("lurker_lab.suites.operations." + adapter, return_value="native-control") as native:
                    self.assertEqual(execute_case(case, context), "native-control")
                    native.assert_called_once()

    def test_arch_and_gentoo_use_their_native_lifecycle_and_shared_linux_smoke(self):
        for host, suffix in (("archlinux", "arch"), ("gentoo", "gentoo")):
            context = {"inputs": object(), "identity": SimpleNamespace(host_id=host), "state": {}, "assets": {}, "lock": {"token": "inert-control"}}
            for operation, adapter in (("package-install", "install_" + suffix), ("package-cycle", "cycle_" + suffix), ("cli-smoke", "cli_smoke")):
                case = SimpleNamespace(recipe={"operation": operation}, plan_sha256="1"*64, planned={"key": "frozen-key"})
                with self.subTest(host=host, operation=operation), patch("lurker_lab.suites.operations." + adapter, return_value="native-control") as native:
                    self.assertEqual(execute_case(case, context), "native-control")
                    native.assert_called_once()
