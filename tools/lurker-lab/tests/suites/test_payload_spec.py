import hashlib
import unittest

from lurker_lab.suites.storage.payload_spec import (PAGE_APPEND, PAGE_BLOCK, SECOND, generated_page,
                                          payload_expectations, storage_sources, verified_payloads)


class PayloadSpecificationControls(unittest.TestCase):
    def test_generated_unicode_page_matches_the_published_fixed_bytes(self):
        data=generated_page()
        self.assertEqual(len(data),1674)
        self.assertEqual(hashlib.sha256(data).hexdigest(),'3dd28fcbabe78fd1a6e5e0a2d5a71761328ad9680cd07eaddfce4167b07db861')
        self.assertEqual(data.decode(),PAGE_BLOCK*6)
        self.assertEqual(data.count(b'\n'),30)
        self.assertNotIn(b'\r',data)

    def test_final_text_identities_match_the_published_append_phase(self):
        page=generated_page()+PAGE_APPEND
        self.assertEqual((len(page),hashlib.sha256(page).hexdigest()),
                         (1731,'d75cfddb44bc2b7d10676e25e1ff75556e3e81eda9a9543bf838224a0b14a705'))
        self.assertEqual((len(SECOND),hashlib.sha256(SECOND).hexdigest()),
                         (54,'762925d808ef8158e2ed9a3a059558dc9aa51a43bd03bc813301de17ff4bbb6f'))

    def test_pdfs_are_fixed_and_append_changes_only_the_two_text_entries(self):
        sources=storage_sources()
        self.assertEqual({name:v['bytes'] for name,v in sources.items()},
                         {'bitcoin.pdf':184292,'ethereum.pdf':597589,'transformer.pdf':2215244,'page.txt':1674})
        self.assertEqual(sources['ethereum.pdf']['sha256'],'d67c009c5d5a0542c8288aee3c4d470b3e2dbe6e664f72f00011543608477fa9')
        self.assertEqual(sources['transformer.pdf']['sha256'],'bdfaa68d8984f0dc02beaca527b76f207d99b666d31d1da728ee0728182df697')
        before,after=payload_expectations('write'),payload_expectations('append')
        self.assertEqual(len(before),4)
        self.assertEqual(len(after),5)
        self.assertEqual(after,payload_expectations('verify'))
        for name in ('bitcoin.pdf','ethereum.pdf','transformer.pdf'):
            self.assertEqual(before[name],after[name])

    def test_incomplete_additional_or_forged_inputs_cannot_supply_a_payload(self):
        for inputs in ({}, {'page.txt':generated_page()}, {name:b'forged' for name in storage_sources()},
                       {name:b'' for name in storage_sources()}|{'unplanned':b'entry'}, []):
            with self.assertRaisesRegex(ValueError,'fixed input set|frozen identity'):
                verified_payloads(inputs,'write')

    def test_unknown_phase_and_mutation_cannot_change_another_expectation(self):
        for phase in ('unknown',None):
            with self.assertRaisesRegex(ValueError,'unknown mounted payload phase'):
                payload_expectations(phase)
        sources=storage_sources()
        sources['bitcoin.pdf']['sha256']='0'*64
        self.assertNotEqual(storage_sources()['bitcoin.pdf']['sha256'],'0'*64)
        expected=payload_expectations('write')
        expected['page.txt']['bytes']=0
        self.assertEqual(payload_expectations('write')['page.txt']['bytes'],1674)
