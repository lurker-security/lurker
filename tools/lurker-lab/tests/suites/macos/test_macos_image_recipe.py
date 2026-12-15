import unittest

from lurker_lab.suites.macos.macos_image_recipe import BACKENDS, macos_image_recipe


class MacImageRecipeControls(unittest.TestCase):
    def test_two_file_routes_have_distinct_encryption_layers_and_installed_dependency(self):
        apple, volume = map(macos_image_recipe, BACKENDS)
        self.assertNotEqual(apple['key'], volume['key'])
        self.assertEqual([recipe['key'].split('/')[5] for recipe in (apple, volume)], ['file', 'file'])
        self.assertEqual(apple['requires'], volume['requires'])
        self.assertEqual(apple['requires'][0].split('/')[1], 'B05')
        self.assertTrue(apple['parameters']['image_encrypted'])
        self.assertFalse(apple['parameters']['volume_encrypted'])
        self.assertFalse(volume['parameters']['image_encrypted'])
        self.assertTrue(volume['parameters']['volume_encrypted'])
        self.assertNotIn('payload_sha256', volume['parameters'])
        self.assertNotIn('new-apfs-volume-locked', [item['id'] for item in apple['assertions']])
        self.assertIn('closed-apfs-volume-locked', [item['id'] for item in volume['assertions']])
