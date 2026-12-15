from dataclasses import replace
import hashlib
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

import lurker_lab
from lurker_lab.common.assets import ASSETS, source_path
from lurker_lab.common.inventory import HOST_IDS, load_site
from lurker_lab.common.records import atomic_json, json_bytes, read_json, sha256_file
from lurker_lab.suites.planning.catalog import pilot_catalog
from lurker_lab.suites.frozen import verify_archive
from lurker_lab.suites.planner import prepare_pilot, prepare_qualification
from lurker_lab.common.recipes.macos_inputs import ASSETS as MACOS_ASSETS
from lurker_lab.build.deb_build import ASSETS as LINUX_ASSETS
from lurker_lab.suites.storage import reader_seeds
from lurker_lab.suites.planning.development_catalog import development_catalog
from lurker_lab.suites.inputs_transfer import pack_inputs, unpack_inputs
from lurker_lab.suites.operations import supported_operations
from lurker_lab.suites.planning.qualification_scope import FILESYSTEMS
import test_workspace as fixtures


def tool_identity():
    package = Path(lurker_lab.__file__).parent
    inventory = {str(path.relative_to(package)): sha256_file(path) for path in package.rglob("*")
                 if path.is_file() and "__pycache__" not in path.parts and path.suffix not in {".pyc", ".pyo"} and path.name != "_build.json"}
    inventory.update({name: sha256_file(source_path(package, name)) for name in ASSETS})
    return {"schema": 1, "commit": "a" * 40, "tree": "b" * 40, "files": inventory}


class FrozenPilotPlannerTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.WorkspaceAdapterTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.source = self.fixture.source
        for name in ("assets/linux/io.lurker.desktop.desktop", "assets/linux/lurker.png", *MACOS_ASSETS):
            path = self.source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(("fixed native integration " + name).encode())
        subprocess.run([self.fixture.git, "-C", str(self.source), "add", "."], check=True)
        subprocess.run([self.fixture.git, "-C", str(self.source), "-c", "user.name=Native fixture", "-c", "user.email=fixture@invalid",
                        "commit", "--quiet", "-m", "Native source asset fixture"], check=True)
        site = load_site(Path(__file__).resolve().parents[2] / "examples/site.toml")
        self.site = replace(site, output_root=self.fixture.root / "coordinator", fixture_cache=self.fixture.root / "fixture-cache")

    def prepare(self, identifier="pilot-native-control", host="debian", suite="smoke"):
        with patch("lurker_lab.common.transport.ssh.SSH.run", side_effect=AssertionError("planning must precede SSH")), \
             patch("lurker_lab.suites.fixtures.bundled_pdf", side_effect=OSError("missing bundled fixture")):
            return prepare_pilot(self.site, self.source, "HEAD", host, version=tool_identity(), identifier=identifier, suite=suite)

    def test_file_suite_freezes_all_file_variants_and_its_scope_before_ssh(self):
        root = self.prepare(suite="file")
        frozen = verify_archive(root)
        self.assertEqual(frozen["catalog"]["kind"], "file-pilot")
        self.assertEqual(len(frozen["plan"]["plan"]), 23)
        self.assertIn("E01 through E11", frozen["presentation"]["limits"][0])
        self.assertEqual(frozen["presentation"]["kind"], "pilot")
        self.assertFalse(read_json(root / "fixtures.json")["payloads"]["bitcoin.pdf"]["available"])

    def test_missing_mac_handoff_refuses_before_creating_an_archive(self):
        from lurker_lab.suites.planning.qualification_candidates import qualification_candidates

        def missing_handoff(lockfile, registered):
            catalog, rows = qualification_candidates(lockfile, registered)
            return catalog, [row for row in rows if not row["key"].startswith("macos/R06/")]

        with (patch("lurker_lab.suites.planning.qualification_candidates.qualification_candidates", side_effect=missing_handoff),
              patch("lurker_lab.suites.planner.bundle_source", side_effect=AssertionError("must reject before source transfer"))):
            with self.assertRaisesRegex(ValueError, "1 R01–R08 procedures, starting with macos/R06"):
                prepare_qualification(self.site, self.source, "HEAD", version=tool_identity())
        self.assertFalse(self.site.output_root.exists())

    def test_freebsd_device_storage_freezes_both_storage_kinds_before_ssh(self):
        frozen = verify_archive(self.prepare(host='freebsd', suite='freebsd-device-storage'))
        self.assertEqual(frozen['catalog']['kind'], 'freebsd-device-storage-pilot')
        self.assertIn('all FreeBSD V01 GELI and VeraCrypt files and assigned partitions', frozen['presentation']['limits'][0])
        cases = [row['key'].split('/') for row in frozen['plan']['plan'] if row['id'] == 'V01']
        self.assertEqual(len(cases), 36)
        self.assertEqual({(parts[2], parts[3], parts[5]) for parts in cases},
                         {(backend, fs, kind) for backend in ('geli', 'veracrypt')
                          for fs in ('xfs', 'btrfs', 'ufs1', 'ufs2', 'ext4', 'hammer2', 'exfat', 'ntfs', 'zfs')
                          for kind in ('file', 'device')})

    def test_netbsd_wedge_selection_freezes_and_describes_the_assigned_cases(self):
        frozen = verify_archive(self.prepare(host='netbsd', suite='netbsd-wedge'))
        self.assertEqual(frozen['catalog']['kind'], 'netbsd-wedge-pilot')
        self.assertIn('assigned CGD wedge', frozen['presentation']['limits'][0])
        cases = [row['key'].split('/') for row in frozen['plan']['plan'] if row['id'] == 'V01']
        file_systems = {'fat32', 'ntfs', 'ext4', 'exfat', 'hammer2', 'zfs'}
        self.assertEqual({parts[3] for parts in cases if parts[5] == 'device'}, file_systems | {'ufs1', 'ufs2'})
        self.assertEqual({parts[3] for parts in cases if parts[5] == 'file'}, file_systems)

    def test_admitted_round_freezes_all_hosts_scope_and_exact_source_revision(self):
        registered = {host: supported_operations(host) for host in HOST_IDS}

        def control_catalog(lockfile_sha256, *, mac_usb_assigned, reboot_hosts):
            self.assertFalse(mac_usb_assigned)
            self.assertEqual(reboot_hosts, set())
            catalog, rows = pilot_catalog(HOST_IDS, lockfile_sha256, registered)
            return catalog | {"kind": "qualification"}, rows

        with (patch("lurker_lab.suites.planner.qualification_catalog", side_effect=control_catalog) as admission,
              patch("lurker_lab.suites.fixtures.bundled_pdf", side_effect=OSError("missing bundled fixture")),
              patch("lurker_lab.common.transport.ssh.SSH.run", side_effect=AssertionError("planning must precede SSH"))):
            root = prepare_qualification(self.site, self.source, "HEAD", version=tool_identity())
        lockfile_sha = sha256_file(self.source / "Cargo.lock")
        self.assertEqual([call.args[0] for call in admission.call_args_list], ["0" * 64, lockfile_sha])
        self.assertEqual(root.parent, self.site.output_root / "rounds")
        self.assertRegex(root.name, r"^round-\d{8}T\d{6}Z-[a-f0-9]{32}$")
        frozen = verify_archive(root)
        self.assertEqual(frozen["plan"]["hosts"], sorted(HOST_IDS))
        self.assertEqual(frozen["catalog"]["kind"], "qualification")
        presentation = frozen["presentation"]
        self.assertEqual(presentation["kind"], "qualification")
        cells = presentation["matrix"]["freebsd"]
        self.assertEqual(len(cells), 10)
        self.assertIn("reader-only", cells[FILESYSTEMS.index("apfs")])
        self.assertEqual(read_json(root / "fixtures.json")["kind"], "qualification")
        self.assertIn("Mac USB sample assignment is absent.", presentation["limits"])

    def test_reader_recipe_freezes_available_or_missing_input_before_dispatch(self):
        def reader_catalog(*args, **kwargs):
            catalog, rows = development_catalog(*args, **kwargs)
            row = next(item for item in rows if item["id"] == "B01")
            recipe = catalog["recipes"].pop(row["recipe_sha256"])
            recipe["parameters"]["reader_seed"] = "ext4"
            checksum = hashlib.sha256(json_bytes(recipe)).hexdigest()
            row["recipe_sha256"] = checksum
            catalog["recipes"][checksum] = recipe
            return catalog, rows

        data = b"small sealed archive substitute"
        digest = hashlib.sha256(data).hexdigest()
        with patch("lurker_lab.suites.planner.development_catalog", reader_catalog), \
             patch.multiple(reader_seeds, BUNDLE_BYTES=len(data), BUNDLE_SHA256=digest), \
             patch.multiple("lurker_lab.suites.fixtures", BUNDLE_BYTES=len(data), BUNDLE_SHA256=digest):
            first = self.prepare(identifier="reader-input-missing", host="openbsd")
            absent = read_json(first / "fixtures.json")["reader_seeds"]
            self.assertEqual(absent, {"available": False, "bytes": len(data), "sha256": digest,
                                      "path": None, "problem": "pinned-input-unavailable"})
            self.site.fixture_cache.mkdir()
            bundle = self.site.fixture_cache / reader_seeds.BUNDLE_NAME
            bundle.write_bytes(data)
            second = self.prepare(identifier="reader-input-present", host="openbsd")
            bundle.unlink()
            transfer = self.fixture.root / "reader-inputs.tar.gz"
            packed = pack_inputs(second, transfer)
            native = unpack_inputs(transfer, packed["sha256"], self.fixture.root / "reader-native-inputs")
            record = read_json(second / "fixtures.json")["reader_seeds"]
            self.assertEqual(record, absent | {"available": True, "path": "fixtures/" + digest, "problem": None})
            self.assertEqual(native["files"][record["path"]], data)
            self.assertEqual(read_json(first / "fixtures.json")["reader_seeds"], absent)

    def test_dragonfly_abi_selection_freezes_only_y03_without_file_fixtures(self):
        with patch('lurker_lab.suites.planner.pilot_fixtures', side_effect=AssertionError('Y03 needs no file fixture')):
            root = self.prepare(host='dragonflybsd', suite='dragonfly-abi')
        frozen = verify_archive(root)
        self.assertEqual(frozen['catalog']['kind'], 'dragonfly-abi-pilot')
        self.assertEqual([row['id'] for row in frozen['plan']['plan']], ['Y03'])
        self.assertEqual(read_json(root / 'fixtures.json')['payloads'], {})
        self.assertIn('Y03', frozen['presentation']['limits'][0])

    def test_dragonfly_abi_rejects_other_hosts_before_bundling(self):
        with patch('lurker_lab.suites.planner.bundle_source', side_effect=AssertionError('must not read source')):
            with self.assertRaisesRegex(ValueError, 'requires the DragonFly host'):
                self.prepare(host='debian', suite='dragonfly-abi')

    def test_dragonfly_reboot_freezes_one_y07_and_all_five_independent_v10_routes(self):
        frozen = verify_archive(self.prepare(host='dragonflybsd', suite='dragonfly-reboot'))
        self.assertEqual(frozen['catalog']['kind'], 'dragonfly-reboot-pilot')
        rows = frozen['plan']['plan']
        for identifier, count in (('B04', 1), ('B05', 1), ('Y07', 1), ('V10', 5)):
            self.assertEqual(sum(row['id'] == identifier for row in rows), count)
        self.assertIn('Y07', frozen['presentation']['limits'][0])
        self.assertIn('V10', frozen['presentation']['limits'][0])

    def test_dragonfly_platform_freezes_both_file_routes_and_the_shared_package_cycle(self):
        frozen = verify_archive(self.prepare(host='dragonflybsd', suite='dragonfly-platform'))
        self.assertEqual(frozen['catalog']['kind'], 'dragonfly-platform-pilot')
        rows = frozen['plan']['plan']
        self.assertEqual([row['id'] for row in rows if row['id'].startswith('Y')],
                         ['Y01', 'Y01', 'Y02', *(['Y04'] * 5), 'Y05', *(['Y06'] * 9), 'Y08'])
        self.assertIn('five Y04 gocryptfs backings', frozen['presentation']['limits'][0])
        self.assertIn('nine Y06 helper and process-loss cases', frozen['presentation']['limits'][0])
        self.assertEqual(sum(row['id'] == 'R03' for row in rows), 3)
        self.assertEqual([row['id'] for row in rows if row['id'] in {'B04', 'B05', 'B06'}], ['B04', 'B05', 'B06'])
        self.assertIn('Y05 replacement controls', frozen['presentation']['limits'][0])

    def test_frontend_selection_freezes_only_the_implemented_frontend_cases(self):
        root = self.prepare(suite="frontend")
        frozen = verify_archive(root)
        self.assertEqual(frozen["catalog"]["kind"], "frontend-pilot")
        self.assertEqual(len(frozen["plan"]["plan"]), 13)
        self.assertIn("S01, S02, S08", frozen["presentation"]["limits"][0])
        self.assertIn("S06", frozen["presentation"]["limits"][0])
        self.assertTrue(any("S06 uses the installed desktop" in item for item in frozen["presentation"]["limits"]))
        self.assertTrue(any("Mac S06 requires Accessibility" in item
                            for item in frozen["presentation"]["limits"]))
        from lurker_lab.suites.storage.payload_spec import storage_sources
        fixtures = read_json(root / "fixtures.json")
        self.assertEqual(fixtures['kind'], 'qualification')
        self.assertEqual(set(fixtures['payloads']), set(storage_sources()))
        self.assertTrue(fixtures['payloads']['page.txt']['available'])

    def test_mac_desktop_selections_freeze_native_apple_storage_inputs(self):
        for suite, identifier in (('frontend', 'S06'), ('regression', 'R06')):
            root = self.prepare(host='macos', suite=suite, identifier='pilot-mac-' + suite)
            frozen = verify_archive(root)
            [case] = [row for row in frozen['plan']['plan'] if row['id'] == identifier]
            self.assertEqual(case['key'].split('/')[:4], ['macos', identifier, 'apple', 'apfs'])
            self.assertEqual(read_json(root / 'fixtures.json')['kind'], 'qualification')

    def test_freebsd_frontend_freezes_the_desktop_storage_fixture(self):
        root = self.prepare(host='freebsd', suite='frontend')
        frozen = verify_archive(root)
        [case] = [row for row in frozen['plan']['plan'] if row['id'] == 'S06']
        self.assertEqual(case['key'].split('/')[:4], ['freebsd', 'S06', 'geli', 'ufs2'])
        self.assertEqual(read_json(root / 'fixtures.json')['kind'], 'qualification')

    def test_openbsd_selection_freezes_o04_after_installation(self):
        root = self.prepare(host="openbsd", suite="openbsd")
        frozen = verify_archive(root)
        self.assertEqual(frozen["catalog"]["kind"], "openbsd-pilot")
        [row] = [row for row in frozen["plan"]["plan"] if row["id"] == "O04"]
        [install] = [row for row in frozen["plan"]["plan"] if row["id"] == "B05"]
        self.assertEqual(row["requires"], [install["key"]])
        recipe = frozen["catalog"]["recipes"][row["recipe_sha256"]]
        self.assertEqual(recipe["operation"], "openbsd-cryfs-authorization")
        self.assertEqual(recipe["phase"], "exercise")
        self.assertIn("installed OpenBSD O04 CryFS authorization", frozen["presentation"]["limits"][0])
        readers = [row for row in frozen["plan"]["plan"] if row["id"] in {"V03", "O05"}]
        self.assertEqual({(row["id"], row["key"].split("/")[3]) for row in readers},
                         {(identifier, filesystem) for identifier in ("V03", "O05")
                          for filesystem in ("apfs", "ext4", "xfs")})
        self.assertTrue(all(row["requires"] == [install["key"]] for row in readers))
        self.assertTrue(read_json(root / "fixtures.json")["reader_seeds"]["available"])

    def test_macos_image_selection_freezes_two_file_cases_with_installed_dependency(self):
        frozen = verify_archive(self.prepare(host='macos', suite='macos-images'))
        rows = frozen['plan']['plan']
        images = [row for row in rows if row['id'] == 'M01']
        install = next(row for row in rows if row['id'] == 'B05')
        self.assertEqual(frozen['catalog']['kind'], 'macos-images-pilot')
        self.assertEqual(len(rows), 18)
        self.assertEqual({row['key'].split('/')[2] for row in images}, {'apfs', 'apple'})
        for row in images:
            self.assertEqual(row['requires'], [install['key']])
            self.assertEqual(row['key'].split('/')[5], 'file')
            self.assertIn('macos-native-image', supported_operations('macos'))
        metadata = {row['key'].split('/')[2]: row for row in rows if row['id'] == 'V09' and '/veracrypt/' not in row['key']}
        self.assertEqual(set(metadata), {'apfs', 'apple'})
        for backend, row in metadata.items():
            self.assertEqual(row['key'], f'macos/V09/{backend}/apfs/inner/file/login-user/cli/passphrase/aes/default')
            self.assertEqual(row['requires'], [install['key']])
        self.assertEqual(metadata['apfs']['assertions'][-3:],
                         ['new-apfs-volume-locked', 'native-apfs-create-profile-match', 'cleanup-complete'])
        self.assertIn('apple-image-create-profile-match', metadata['apple']['assertions'])
        vera = [row for row in rows if row['id'] == 'V09' and '/veracrypt/' in row['key']]
        self.assertEqual({row['key'] for row in vera},
                         {f'macos/V09/veracrypt/exfat/inner/file/login-user/cli/{credential}/{cipher}/default'
                          for cipher in ('aes', 'serpent', 'twofish') for credential in ('passphrase', 'keyfile')})
        self.assertTrue(all(row['requires'] == [install['key']] and 'original-headers-preserved' in row['assertions'] for row in vera))
        self.assertNotIn('macos-native-image', supported_operations('freebsd'))
        self.assertIn('M01 Apple and APFS file cases', frozen['presentation']['limits'][0])
        with self.assertRaisesRegex(ValueError, 'requires the macOS host'):
            self.prepare(host='freebsd', suite='macos-images')

    def test_luks_metadata_freezes_twelve_installed_linux_cases(self):
        frozen = verify_archive(self.prepare(host='debian', suite='linux-luks-metadata'))
        rows = frozen['plan']['plan']
        selected = [row for row in rows if row['id'] == 'V09']
        install = next(row['key'] for row in rows if row['id'] == 'B05')
        self.assertEqual(frozen['catalog']['kind'], 'luks-metadata-pilot')
        self.assertEqual(len(selected), 12)
        self.assertTrue(all(row['requires'] == [install] for row in selected))
        self.assertIn('V09 LUKS1 and LUKS2 profiles', frozen['presentation']['limits'][0])

    def test_veracrypt_metadata_freezes_twelve_installed_linux_cases(self):
        frozen = verify_archive(self.prepare(host='debian', suite='linux-veracrypt-metadata'))
        rows = frozen['plan']['plan']
        selected = [row for row in rows if row['id'] == 'V09']
        install = next(row['key'] for row in rows if row['id'] == 'B05')
        self.assertEqual(frozen['catalog']['kind'], 'veracrypt-metadata-pilot')
        self.assertEqual(len(selected), 12)
        self.assertEqual({row['key'].split('/')[-2] for row in selected}, {'aes', 'serpent', 'twofish'})
        self.assertTrue(all(row['requires'] == [install] for row in selected))
        self.assertIn('V09 VeraCrypt kernel-backed and login-user profiles', frozen['presentation']['limits'][0])
        with self.assertRaisesRegex(ValueError, 'requires Linux hosts'):
            self.prepare(host='freebsd', suite='linux-veracrypt-metadata')

    def test_storage_options_freezes_native_v08_on_each_platform(self):
        for host in ('debian', 'netbsd', 'macos'):
            with self.subTest(host=host):
                frozen = verify_archive(self.prepare(host=host, suite='storage-options', identifier=f'v08-{host}'))
                [row] = [row for row in frozen['plan']['plan'] if row['id'] == 'V08']
                self.assertEqual(frozen['catalog']['kind'], 'storage-options-pilot')
                recipe = frozen['catalog']['recipes'][row['recipe_sha256']]
                self.assertTrue(recipe['parameters']['negative_tests_permitted'])
                self.assertIn('V08 installed storage option refusals', frozen['presentation']['limits'][0])

    def test_macos_reopen_selection_freezes_full_inputs_and_uses_each_matching_backend_prerequisite(self):
        root = self.prepare(host='macos', suite='macos-reopen')
        frozen = verify_archive(root)
        self.assertEqual(frozen['catalog']['kind'], 'macos-reopen-pilot')
        self.assertEqual(len(frozen['plan']['plan']), 19)
        cases = [row for row in frozen['plan']['plan'] if row['id'] == 'M05']
        self.assertEqual({row['key'].split('/')[2] for row in cases}, {'apfs', 'apple', 'veracrypt', 'gocryptfs', 'cryfs', 'cryptomator'})
        prerequisites = {'apfs': 'M01', 'apple': 'M01', 'veracrypt': 'M04', 'gocryptfs': 'M03', 'cryfs': 'M03', 'cryptomator': 'B05'}
        keys = {row['key'] for row in frozen['plan']['plan']}
        for row in cases:
            _, _, backend, filesystem, *_ = row['key'].split('/')
            required, = row['requires']
            self.assertIn(required, keys)
            prefix = ['B05', 'none', 'none'] if backend == 'cryptomator' else [prerequisites[backend], backend, filesystem]
            self.assertEqual(required.split('/')[1:4], prefix)
        self.assertEqual(read_json(root / 'fixtures.json')['kind'], 'qualification')

    def test_macos_platform_selection_freezes_owned_files_and_virtual_refusals(self):
        frozen = verify_archive(self.prepare(host='macos', suite='macos-platform'))
        cases = [row for row in frozen['plan']['plan'] if row['id'] in {'M02', 'M04', 'M06'}]
        included = [row for row in cases if row['id'] != 'M06']
        self.assertEqual(frozen['catalog']['kind'], 'macos-platform-pilot')
        self.assertEqual({row['key'].split('/')[3] for row in included}, {'btrfs', 'xfs', 'ufs2'})
        self.assertEqual({row['key'].split('/')[5] for row in included}, {'file'})
        self.assertEqual(len(cases), 7)
        self.assertEqual({row['key'].split('/')[-1] for row in included if row['id'] == 'M04'},
                         {'same-parent', 'cross-parent-refusal'})
        [device] = [row for row in cases if row['id'] == 'M06']
        self.assertTrue(device['key'].endswith('/device-create-refusals'))
        recipe = frozen['catalog']['recipes'][device['recipe_sha256']]
        self.assertEqual(recipe['fixture'], 'private-virtual-gpt-partition')
        self.assertEqual(recipe['artifact_kind'], 'installed')
        self.assertEqual({row['key'].split('/')[3] for row in included if row['key'].endswith('/apple-refusal')},
                         {'btrfs', 'xfs'})

    def test_macos_directory_selection_uses_only_native_backing_routes_and_pinned_payload(self):
        root = self.prepare(host='macos', suite='macos-directory')
        frozen = verify_archive(root)
        cases = [row for row in frozen['plan']['plan'] if row['id'] == 'M03']
        self.assertEqual(frozen['catalog']['kind'], 'macos-directory-pilot')
        self.assertEqual({tuple(row['key'].split('/')[2:4]) for row in cases}, {('gocryptfs', 'ext4'), ('cryfs', 'exfat')})
        self.assertEqual(read_json(root / 'fixtures.json')['kind'], 'qualification')

    def test_distribution_plan_freezes_the_registered_recipes_storage_fixtures(self):
        root = self.prepare(host="gentoo", suite="distribution")
        frozen = verify_archive(root)
        self.assertEqual(frozen["catalog"]["kind"], "distribution-pilot")
        fixture_lock = read_json(root / "fixtures.json")
        self.assertEqual(fixture_lock["kind"], "qualification")
        self.assertTrue(fixture_lock["payloads"]["page.txt"]["available"])
        self.assertEqual([row["id"] for row in frozen["plan"]["plan"] if row["id"].startswith("D")], ["D06"])

    def test_all_hosts_freeze_one_source_catalog_and_both_platform_asset_sets_before_ssh(self):
        frozen = verify_archive(self.prepare(host="all", suite="implemented"))
        self.assertEqual(frozen["plan"]["hosts"], sorted(HOST_IDS))
        self.assertEqual(len(frozen["plan"]["plan"]), 361)
        self.assertEqual(frozen["catalog"]["kind"], "implemented-pilot")
        profiles = read_json(self.site.output_root / "pilots/pilot-native-control/profiles.json")
        self.assertEqual(set(profiles["hosts"]), set(HOST_IDS))
        assets = read_json(self.site.output_root / "pilots/pilot-native-control/source-assets.json")
        self.assertEqual(set(assets["files"]), set(MACOS_ASSETS) | set(LINUX_ASSETS))
        for host in HOST_IDS:
            self.assertNotIn("setup/" + host + ".json", frozen["files"])
            self.assertEqual(frozen["presentation"]["matrix"][host], ["not selected"] * 10)
        self.assertEqual(frozen["presentation"]["kind"], "pilot")
        self.assertEqual({row["host"] for row in frozen["plan"]["plan"] if row["id"] == "S05"}, set(HOST_IDS))
        self.assertTrue(any("Mac S05" in item for item in frozen["presentation"]["limits"]))
        self.assertTrue(any("X11 S05 requires a reply from the original window" in item for item in frozen["presentation"]["limits"]))

    def test_one_missing_host_adapter_rejects_the_entire_plan_before_source_or_ssh(self):
        def registry(host):
            return supported_operations(host) - ({"credential-smoke"} if host == "netbsd" else set())
        with patch("lurker_lab.suites.planner.supported_operations", side_effect=registry), \
             patch("lurker_lab.suites.planner.bundle_source", side_effect=AssertionError("must not read source")):
            with self.assertRaisesRegex(ValueError, "credential-smoke"):
                self.prepare(host="all", suite="implemented")
        self.assertFalse(self.site.output_root.exists())

    def test_all_host_selection_requires_the_complete_eleven_host_inventory(self):
        self.site = replace(self.site, hosts={name: host for name, host in self.site.hosts.items() if name != "macos"})
        with self.assertRaisesRegex(ValueError, "all eleven"):
            self.prepare(host="all", suite="implemented")
        self.assertFalse(self.site.output_root.exists())

    def test_unrelated_installer_output_never_enters_an_eleven_host_plan(self):
        self.site.output_root.mkdir(mode=0o700)
        atomic_json(self.site.output_root / "setup/001/hosts/openbsd/receipt.json", {"action": "apply", "invalid": True})
        root = self.prepare(host="all", suite="implemented")
        frozen = verify_archive(root)
        self.assertEqual(len(frozen["plan"]["plan"]), 361)
        self.assertFalse((root / "setup").exists())
        self.assertFalse(any("setup" in item.lower() for item in frozen["presentation"]["limits"]))

    def test_storage_selection_freezes_every_payload_before_ssh_and_keeps_missing_inputs_explicit(self):
        from lurker_lab.suites.storage.payload_spec import storage_sources
        frozen = verify_archive(self.prepare(suite="storage"))
        self.assertEqual((frozen["catalog"]["kind"], len(frozen["plan"]["plan"])), ("storage-pilot", 10))
        import json
        lock = json.loads(frozen["files"]["fixtures.json"])
        self.assertEqual(lock["kind"], "qualification")
        self.assertEqual(set(lock["payloads"]), set(storage_sources()))
        self.assertTrue(lock["payloads"]["page.txt"]["available"])
        self.assertFalse(lock["payloads"]["ethereum.pdf"]["available"])
        self.assertTrue({"S03","S04"}<={row["id"] for row in frozen["plan"]["plan"]})

    def test_freebsd_storage_freezes_native_recipes_and_payloads_without_linux_policy_cases(self):
        from lurker_lab.suites.storage.payload_spec import storage_sources
        frozen = verify_archive(self.prepare(host='freebsd', suite='storage'))
        self.assertEqual(len(frozen['plan']['plan']), 10)
        self.assertEqual({row['host'] for row in frozen['plan']['plan']}, {'freebsd'})
        self.assertEqual({row['id'] for row in frozen['plan']['plan']},
                         {'B01', 'B02', 'B03', 'B04', 'B05', 'B06', 'S01', 'S03', 'S04', 'E01'})
        import json
        lock = json.loads(frozen['files']['fixtures.json'])
        self.assertEqual((lock['kind'], set(lock['payloads'])), ('qualification', set(storage_sources())))
        for row in frozen['plan']['plan']:
            if row['id'] in {'S03', 'S04'}:
                recipe = frozen['catalog']['recipes'][row['recipe_sha256']]
                self.assertEqual(recipe['parameters']['profile']['filesystem'], 'ufs2')
                self.assertEqual([key.split('/')[1] for key in row['requires']], ['B05'])
        self.assertTrue(any('Linux, FreeBSD and NetBSD' in limit for limit in frozen['presentation']['limits']))

    def test_ufs2_freezes_input_lock_for_file_device_and_directory_cases(self):
        from lurker_lab.suites.storage.payload_spec import storage_sources
        root = self.prepare(host="fedora", suite="linux-ufs2-namespace")
        frozen = verify_archive(root)
        lock = read_json(root / "fixtures.json")
        self.assertEqual((lock["kind"], set(lock["payloads"])), ("qualification", set(storage_sources())))
        rows = {(row['id'], row['key'].split('/')[2], row['key'].split('/')[5]): row
                for row in frozen['plan']['plan'] if row['id'] in {'L05', 'V01'}}
        self.assertEqual(len(frozen['plan']['plan']), 18)
        directory = {'cryfs', 'gocryptfs', 'cryptomator'}
        self.assertEqual(set(rows), {('L05', 'luks', 'file')}
                         | {('V01', backend, source) for backend in ('luks', 'luks1', 'veracrypt')
                            for source in ('file', 'device')}
                         | {('L05', backend, 'file-backed-dir') for backend in directory})
        for (identifier, backend, source), row in rows.items():
            self.assertEqual(row['requires'][0].split('/')[:2], ['fedora', 'B05'])
            if backend in directory:
                self.assertIn('corrected-ufs2-driver-match', row['assertions'])
                self.assertIn('namespace-payload-move-file-between-parents', row['assertions'])
                self.assertIn('plain-ufs2-retired', row['assertions'])
                continue
            if source == 'device':
                self.assertIn('namespace-source-chain-stable', row['assertions'])
                self.assertIn('close-verify-native-resources-released', row['assertions'])
            else:
                self.assertIn('namespace-worker-exit', row['assertions'])
                self.assertIn('close-verify-ufs2-driver-terminal', row['assertions'])
            if identifier == 'V01':
                self.assertIn('reopened-ufs2-unrelated-access-denied', row['assertions'])
                self.assertIn('ufs2-feature-observations-recorded', row['assertions'])
            if backend == 'luks1':
                recipe = frozen['catalog']['recipes'][row['recipe_sha256']]
                parameters = recipe['parameters']
                profile = parameters['profile'] if source == 'device' else parameters['create_profile']
                self.assertEqual((profile['backend'], profile['cipher']), ('luks1', 'aes'))

    def test_netbsd_storage_freezes_the_installed_cgd_ffs_lifecycle(self):
        frozen = verify_archive(self.prepare(host='netbsd', suite='storage'))
        rows = [row for row in frozen['plan']['plan'] if row['id'] in {'S03', 'S04', 'N01'}]
        self.assertEqual(len(rows), 3)
        for row in rows:
            recipe = frozen['catalog']['recipes'][row['recipe_sha256']]
            profile = recipe['parameters']['profile']
            self.assertEqual((profile['system'], profile['backend'], profile['native_filesystem']), ('NetBSD', 'cgd', 'ffs'))
            self.assertEqual([key.split('/')[1] for key in row['requires']], ['B05'])

    def test_unknown_suite_is_rejected_before_source_or_host_operations(self):
        with patch("lurker_lab.suites.planner.bundle_source", side_effect=AssertionError("invalid selection must not read source")):
            with self.assertRaisesRegex(ValueError, "unknown development suite"):
                self.prepare(suite="unknown")
        self.assertFalse(self.site.output_root.exists())

    def test_policy_selection_freezes_four_file_requests_and_one_owned_device_without_physical_credit(self):
        frozen = verify_archive(self.prepare(suite="policy"))
        self.assertEqual((frozen["catalog"]["kind"], len(frozen["plan"]["plan"])), ("policy-pilot", 13))
        self.assertEqual(len([row for row in frozen["plan"]["plan"] if row["id"] == "L08"]), 5)
        self.assertTrue(any("no physical-device qualification credit" in item for item in frozen["presentation"]["limits"]))

    def test_native_source_bundle_catalog_assets_and_missing_prerequisites_are_frozen_before_ssh(self):
        root = self.prepare()
        frozen = verify_archive(root)
        self.assertEqual([row["id"] for row in frozen["plan"]["plan"]], ["B01", "B02", "B03", "B04", "B05", "B06", "E01", "S01"])
        self.assertEqual(frozen["plan"]["suite_commit"], "a" * 40)
        self.assertNotEqual(frozen["plan"]["suite_commit"], frozen["plan"]["product_commit"])
        self.assertFalse((root / "setup").exists())
        self.assertFalse(read_json(root / "fixtures.json")["payloads"]["bitcoin.pdf"]["available"])
        assets = read_json(root / "source-assets.json")
        self.assertEqual(assets["commit"], frozen["plan"]["product_commit"])
        self.assertEqual(assets["files"]["assets/linux/lurker.png"], sha256_file(self.source / "assets/linux/lurker.png"))
        self.assertEqual(frozen["presentation"]["matrix"]["debian"], ["not selected"] * 10)

    def test_uncommitted_product_edits_are_preserved_and_cannot_become_expected_bytes(self):
        original = (self.source / "Cargo.lock").read_bytes()
        (self.source / "Cargo.lock").write_bytes(b"local developer edit\n")
        root = self.prepare()
        frozen = verify_archive(root)
        recipe = next(item for item in frozen["catalog"]["recipes"].values() if item["id"] == "B01")
        self.assertEqual(recipe["parameters"]["lockfile_sha256"], hashlib.sha256(original).hexdigest())
        self.assertEqual((self.source / "Cargo.lock").read_bytes(), b"local developer edit\n")

    def test_mac_packaging_assets_are_frozen_from_the_product_commit_before_ssh(self):
        operations = {"workspace-check", "workspace-tests", "script-tests", "release-build", "package-install", "package-cycle", "cli-smoke", "age-passphrase"}
        original = sha256_file(self.source / "LICENSE")
        (self.source / "LICENSE").write_bytes(b"uncommitted license edit")
        with patch("lurker_lab.suites.planner.supported_operations", return_value=operations):
            root = self.prepare(host="macos")
        assets = read_json(root / "source-assets.json")
        self.assertEqual(set(assets["files"]), set(MACOS_ASSETS))
        self.assertEqual(assets["files"]["LICENSE"], original)
        self.assertEqual((self.source / "LICENSE").read_bytes(), b"uncommitted license edit")

    def test_unimplemented_native_packaging_is_rejected_before_source_or_host_operations(self):
        with patch("lurker_lab.suites.planner.bundle_source", side_effect=AssertionError("must reject before source transfer")), \
                patch("lurker_lab.suites.planner.supported_operations", return_value={"workspace-check"}):
            with self.assertRaisesRegex(ValueError, "not implemented"):
                prepare_pilot(self.site, self.source, "HEAD", "openbsd", version=tool_identity())
        self.assertFalse(self.site.output_root.exists())

    def test_netbsd_freezes_all_eight_native_operations_before_any_ssh_connection(self):
        root = self.prepare(host="netbsd")
        frozen = verify_archive(root)
        self.assertEqual(frozen["plan"]["hosts"], ["netbsd"])
        self.assertEqual(len(frozen["plan"]["plan"]), 8)
        smoke = next(recipe for recipe in frozen["catalog"]["recipes"].values() if recipe["id"] == "S01")
        self.assertIn("storage-inventory-readable", [item["id"] for item in smoke["assertions"]])

    def test_openbsd_freezes_all_eight_native_operations_before_any_ssh_connection(self):
        root = self.prepare(host="openbsd")
        frozen = verify_archive(root)
        self.assertEqual(frozen["plan"]["hosts"], ["openbsd"])
        self.assertEqual(len(frozen["plan"]["plan"]), 8)
        smoke = next(recipe for recipe in frozen["catalog"]["recipes"].values() if recipe["id"] == "S01")
        self.assertIn("storage-inventory-readable", [item["id"] for item in smoke["assertions"]])

    def test_a_prepared_round_cannot_be_replaced_by_a_second_plan(self):
        root = self.prepare()
        before = (root / "inputs.json").read_bytes()
        with self.assertRaisesRegex(ValueError, "already exists"):
            self.prepare()
        self.assertEqual((root / "inputs.json").read_bytes(), before)
