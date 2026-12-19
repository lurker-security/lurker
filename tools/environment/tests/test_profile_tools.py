import unittest
from unittest.mock import patch

from lurker_lab.environment.profiles import load_profile, select_tools


class NativeToolSelectionTests(unittest.TestCase):
    def test_openbsd_searches_native_installations_unless_explicitly_configured(self):
        profile = load_profile("openbsd")
        with patch("lurker_lab.environment.openbsd.openssl_path", return_value="/native/selected") as choose:
            self.assertEqual(select_tools(profile, {})["openssl"], "/native/selected")
            self.assertEqual(select_tools(profile, {"openssl": "/site/openssl"})["openssl"], "/site/openssl")
            choose.assert_called_once_with(profile["tools"]["openssl"])
