import unittest

from lurker_lab.suites.macos.macos_image_recipe import BACKENDS, macos_image_recipe


class MacImageRecipeControls(unittest.TestCase):
    def test_apple_files_use_image_encryption_only(self):
        self.assertEqual(BACKENDS, ('apple',))
        apple = macos_image_recipe('apple')
        self.assertEqual(apple['key'].split('/')[5], 'file')
        self.assertEqual(apple['requires'][0].split('/')[1], 'B05')
        self.assertTrue(apple['parameters']['image_encrypted'])
        self.assertFalse(apple['parameters']['volume_encrypted'])
        with self.assertRaises(ValueError):
            macos_image_recipe('apfs')
