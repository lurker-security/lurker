import unittest

from lurker_lab.environment.bsd_packages import one_version
from lurker_lab.environment.packages import package_adapter


class BSDPackageTests(unittest.TestCase):
    def test_catalog_filter_uses_exact_package_stems(self):
        text = "processing remote summary\n\nboost-headers-1.92.0  C++ headers\nboost-libs-1.92.0 C++ libs\n"
        self.assertEqual(one_version(text, "boost-headers", required=True), "1.92.0")
        self.assertIsNone(one_version(text, "boost", required=False))
        text = "debug-xdotool-4.20260303.1v0\nxdotool-4.20260303.1v0\n"
        self.assertEqual(one_version(text, "xdotool", required=True), "4.20260303.1v0")
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            one_version("python-3.13\npython-3.14\n", "python", required=True)

    def test_native_package_arguments_include_the_frozen_version(self):
        for manager in ("pkgin", "pkg_add"):
            self.assertEqual(package_adapter(manager, "/usr/bin/sudo").argument("cmake", "4.4.3"), "cmake-4.4.3")


if __name__ == "__main__":
    unittest.main()
