from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.environment.profiles import select_tools, tool_candidates


class NativeToolSelectionTests(unittest.TestCase):
    def test_native_alias_or_versioned_program_is_selected_after_installation(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            old, current, alias = (root / name for name in ('openssl40', 'openssl35', 'openssl'))
            profile = {'tools': {'openssl': str(old)},
                       'tool_candidates': {'openssl': list(map(str, (alias, old, current)))}}
            self.assertEqual(select_tools(profile, {})['openssl'], str(old))
            current.write_text('native executable fixture\n')
            current.chmod(0o700)
            self.assertEqual(select_tools(profile, {})['openssl'], str(current))
            alias.symlink_to(current)
            self.assertEqual(select_tools(profile, {})['openssl'], str(alias))
            current.chmod(0o600)
            self.assertEqual(select_tools(profile, {})['openssl'], str(old))

    def test_explicit_site_tool_is_preserved_even_when_missing(self):
        profile = {'tools': {'openssl': '/native/default'}, 'tool_candidates': {'openssl': ['/native/alternative']}}
        with patch.object(Path, 'is_file', side_effect=AssertionError('site override must not trigger fallback')):
            self.assertEqual(select_tools(profile, {'openssl': '/operator/missing'}), {'openssl': '/operator/missing'})

    def test_bad_candidate_definitions_are_rejected_before_native_selection(self):
        for candidates in ({'unknown': ['/native/tool']}, {'openssl': []}, {'openssl': '/native/tool'},
                           {'openssl': ['/native/../tool']}, {'openssl': ['/native/tool', '/native/tool']},
                           {'openssl': ['/native/tool\nother']}, {'openssl': [None]}):
            with self.subTest(candidates=candidates), self.assertRaises(ValueError):
                tool_candidates({'tools': {'openssl': '/native/default'}, 'tool_candidates': candidates})
