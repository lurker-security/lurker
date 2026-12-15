import copy
import hashlib
import unittest
from unittest.mock import patch

from lurker_lab.suites.fixtures import bundled_pdf, qualification_fixtures, validate_lock
from lurker_lab.suites.storage.payload_spec import generated_page, storage_sources


class StorageFixtureControls(unittest.TestCase):
    def unavailable(self):
        with patch('lurker_lab.suites.fixtures.bundled_pdf',side_effect=OSError('unavailable')):
            return qualification_fixtures()

    def test_unavailable_pdfs_keep_all_fixed_expectations_and_the_generated_page(self):
        lock,files=self.unavailable()
        self.assertEqual(lock['kind'],'qualification')
        self.assertEqual(set(lock['payloads']),set(storage_sources()))
        for name,source in storage_sources().items():
            record=lock['payloads'][name]
            self.assertEqual({key:record[key] for key in ('url','bytes','sha256')},
                             {key:source[key] for key in ('url','bytes','sha256')})
            self.assertEqual(record['available'],name=='page.txt')
        self.assertEqual(list(files.values()),[generated_page()])
        validate_lock(lock,files)

    def test_missing_extra_or_changed_metadata_cannot_redefine_qualification_inputs(self):
        lock,files=self.unavailable()
        for change in ('missing','extra','url','bytes','sha256','generated-missing'):
            altered=copy.deepcopy(lock)
            if change=='missing':
                del altered['payloads']['ethereum.pdf']
            elif change=='extra':
                altered['payloads']['unexpected']=altered['payloads']['ethereum.pdf']
            elif change=='generated-missing':
                altered['payloads']['page.txt'].update(available=False,path=None,problem='pinned-input-unavailable')
            else:
                altered['payloads']['ethereum.pdf'][change]={'url':'https://invalid.example/changed','bytes':1,'sha256':'0'*64}[change]
            with self.subTest(change=change),self.assertRaises(ValueError):
                validate_lock(altered,files)

    def test_generated_origin_is_not_a_general_network_source_or_a_pilot_escape(self):
        lock,files=self.unavailable()
        record=lock['payloads']['page.txt']
        pilot={'schema':1,'kind':'pilot','payloads':{'page.txt':record}}
        with self.assertRaisesRegex(ValueError,'HTTPS'):
            validate_lock(pilot,files)
        altered=copy.deepcopy(lock)
        altered['payloads']['ethereum.pdf']['url']=record['url']
        with self.assertRaisesRegex(ValueError,'predefined identity'):
            validate_lock(altered,files)

    def test_all_four_inputs_are_available_offline(self):
        with patch("socket.socket.connect", side_effect=AssertionError("unexpected network access")):
            lock, files = qualification_fixtures()
        self.assertEqual(len(files), 4)
        for name, source in storage_sources().items():
            with self.subTest(name=name):
                record = lock["payloads"][name]
                self.assertTrue(record["available"])
                data = files[record["path"]]
                self.assertEqual(len(data), source["bytes"])
                self.assertEqual(hashlib.sha256(data).hexdigest(), source["sha256"])

    def test_changed_pdf_blocks_only_that_input(self):
        def read_pdf(name):
            data = bundled_pdf(name)
            return data[::-1] if name == "ethereum.pdf" else data

        with patch("lurker_lab.suites.fixtures.bundled_pdf", side_effect=read_pdf):
            lock, files = qualification_fixtures()
        validate_lock(lock, files)
        self.assertTrue(lock["payloads"]["bitcoin.pdf"]["available"])
        self.assertFalse(lock["payloads"]["ethereum.pdf"]["available"])
        self.assertTrue(lock["payloads"]["transformer.pdf"]["available"])
        self.assertEqual(len(files), 3)

    def test_changed_generated_bytes_or_an_unplanned_payload_refuse_the_archive(self):
        lock,files=self.unavailable()
        relative=lock['payloads']['page.txt']['path']
        with self.assertRaisesRegex(ValueError,'fixed length or digest'):
            validate_lock(lock,files|{relative:generated_page()+b'changed'})
        with self.assertRaisesRegex(ValueError,'unplanned'):
            validate_lock(lock,files|{'fixtures/unplanned':b'unexpected'})
