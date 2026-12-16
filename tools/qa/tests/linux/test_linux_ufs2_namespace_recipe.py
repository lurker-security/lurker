import unittest

from lurker_lab.suites.planning.catalog import LINUX, key_for
from lurker_lab.suites.linux.linux_ufs2_namespace_recipe import linux_ufs2_namespace_recipe
from lurker_lab.suites.storage.mounted_namespace import NAMESPACE_ACTIONS
from lurker_lab.suites.storage.mounted_payload import payload_actions
from lurker_lab.suites.schema import case_key


class LinuxUfs2NamespaceRecipeTests(unittest.TestCase):
    def test_routes_are_encrypted_files_for_the_six_linux_hosts(self):
        keys = set()
        for host in LINUX:
            recipe = linux_ufs2_namespace_recipe(host)
            keys.add(recipe["key"])
            self.assertEqual(case_key(recipe["key"])[:7], [host, "L05", "luks", "ufs2", "inner", "file", "mixed"])
            self.assertEqual(recipe["requires"], [key_for(host, "B05")])
            self.assertEqual(recipe["parameters"]["filesystem_option"], "ufs2")
            self.assertFalse(recipe["parameters"]["force"])
        self.assertEqual(len(keys), 6)
        with self.assertRaisesRegex(ValueError, "assigned Linux host"):
            linux_ufs2_namespace_recipe("freebsd")

    def test_namespace_driver_shutdown_and_reopened_hashes_have_frozen_assertions(self):
        recipe = linux_ufs2_namespace_recipe("fedora")
        ids = [step["id"] for step in recipe["assertions"]]
        self.assertEqual(len(ids), len(set(ids)))
        namespace = ["namespace-" + action for action in NAMESPACE_ACTIONS]
        start = ids.index(namespace[0])
        self.assertEqual(ids[start:start + len(namespace)], namespace)
        self.assertEqual(recipe["assertions"][ids.index("namespace-worker-exit")]["expected"], 0)
        self.assertLess(ids.index("ufs-formatter-ready"), ids.index("create-completed"))
        for phase in ("write", "append", "verify"):
            marker = f"close-{phase}-ufs2-driver-terminal"
            self.assertLess(ids.index(f"close-{phase}-native-resources-released"), ids.index(marker))
            self.assertLess(ids.index(marker), ids.index("source-identity-stable"))
            for action in payload_actions(phase):
                self.assertLess(ids.index(f"payload-{phase}-{action}"), ids.index(marker))
