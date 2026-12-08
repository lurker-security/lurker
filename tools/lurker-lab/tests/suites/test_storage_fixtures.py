import copy
import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.fixtures import qualification_fixtures, validate_lock
from lurker_lab.suites.payload_spec import generated_page, storage_sources


class StorageFixtureControls(unittest.TestCase):
    def unavailable(self):
        with patch('lurker_lab.suites.fixtures.fetch_pinned',side_effect=OSError('unavailable')):
            return qualification_fixtures('/unused/cache')

    def test_unavailable_downloads_keep_all_fixed_expectations_and_the_generated_page(self):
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

    def test_each_download_is_revalidated_and_a_changed_cache_blocks_only_that_input(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary)
            sources=storage_sources()
            data={}
            for name in ('bitcoin.pdf','ethereum.pdf','transformer.pdf'):
                data[name]=('public protocol fixture '+name+'\n').encode()
                sources[name].update(bytes=len(data[name]),sha256=hashlib.sha256(data[name]).hexdigest())
                (root/name).write_bytes(data[name]+(b'changed' if name=='ethereum.pdf' else b''))
            with patch('lurker_lab.suites.fixtures.storage_sources',return_value=sources), \
                 patch('lurker_lab.suites.fixtures.fetch_pinned',side_effect=lambda source,cache:root/source['name']) as fetch:
                lock,files=qualification_fixtures(root)
                validate_lock(lock,files)
            self.assertEqual(fetch.call_count,3)
            self.assertTrue(lock['payloads']['bitcoin.pdf']['available'])
            self.assertFalse(lock['payloads']['ethereum.pdf']['available'])
            self.assertTrue(lock['payloads']['transformer.pdf']['available'])
            self.assertEqual(len(files),3)

    def test_changed_generated_bytes_or_an_unplanned_payload_refuse_the_archive(self):
        lock,files=self.unavailable()
        relative=lock['payloads']['page.txt']['path']
        with self.assertRaisesRegex(ValueError,'fixed length or digest'):
            validate_lock(lock,files|{relative:generated_page()+b'changed'})
        with self.assertRaisesRegex(ValueError,'unplanned'):
            validate_lock(lock,files|{'fixtures/unplanned':b'unexpected'})
