import unittest

from lurker_lab.suites.planning.candidate_catalog import candidate_catalog
from lurker_lab.suites.planning.development_catalog import development_catalog
from lurker_lab.suites.operations import supported_operations


class CandidateCatalogTests(unittest.TestCase):
    def test_source_control_is_unavailable_for_installed_products(self):
        with self.assertRaisesRegex(ValueError, "unavailable"):
            candidate_catalog(["freebsd"], "0" * 64, {"freebsd": supported_operations("freebsd")},
                              suites=["regression"], cases=["R05"], reboot_hosts=set())

    def test_saved_installation_resolves_only_the_scheduler_dependency(self):
        hosts = ["debian"]
        registered = {"debian": supported_operations("debian")}
        old_catalog, old_rows = development_catalog(hosts, "0" * 64, registered, suite="storage")
        catalog, rows = candidate_catalog(hosts, "0" * 64, registered, suites=["storage"], cases=["S03"],
                                          reboot_hosts=set())
        original = next(row for row in old_rows if row["id"] == "S03")
        self.assertEqual(rows, [original | {"requires": []}])
        digest = original["recipe_sha256"]
        self.assertEqual(catalog["recipes"][digest], old_catalog["recipes"][digest])
        self.assertEqual(catalog["recipes"][digest]["requires"], original["requires"])
