from copy import deepcopy
import json
import unittest

from lurker_lab.suites.interfaces.helper_create_facts import helper_create_completed_valid,helper_create_ready_valid
from storage.test_storage_helper_input import input_context,input_identities


def observer_facts(context=None,guardian=None,launcher=None):
    context=input_context() if context is None else context
    if guardian is None:guardian,launcher=input_identities()
    base=launcher['pid']
    sudo=launcher|{'pid':base+3,'ppid':launcher['pid'],'uids':[context['lock']['uid'],0,0,0],'start_ticks':703}
    workflow=launcher|{'pid':base+4,'ppid':sudo['pid'],'uids':[0]*4,'gids':[0]*4,'start_ticks':704}
    formatter=workflow|{'pid':base+5,'ppid':workflow['pid'],'start_ticks':705}
    initializer=formatter|{'pid':base+6,'start_ticks':706}
    observer=workflow|{'pid':base+7,'ppid':guardian['pid'],'start_ticks':707}
    deadline='2026-12-09T00:00:00Z'
    ready={'schema':1,'state':'ready','scope':'helper-create-observer-ready','observer':observer,
           'guardian':guardian,'launcher':launcher,'deadline':deadline}
    source={'device':2049,'inode':17,'mode':0o100600,'uid':0,'gid':0,'links':1,'bytes':536870912}
    executable={'path':'/usr/lib/lurker/bin/lurker-helper','sha256':context['helper_sha256'],'device':2049,
                'inode':18,'mode':0o100755,'uid':0,'gid':0,'bytes':1234}
    crypto_executable=executable|{'path':'/usr/sbin/cryptsetup','sha256':'d'*64,'inode':19}
    def absent(original):
        return {'schema':1,'pid':original['pid'],'boot':original['boot'],'original_start_ticks':original['start_ticks'],
                'state':'absent','original_absent':True}
    format_policy={'policy':'linux-default-aes-helper-create-v2','phase':'format','type':'luks2','cipher':'aes-xts-plain64',
                   'key_bits':512,'kdf':'argon2id','memory_limit_kib':1048576,'calibration_target_ms':5000,
                   'random_source_option':'urandom','interactive_verification':False,'credential_transport':'stdin-option'}
    initialize_policy={'policy':'linux-default-aes-helper-create-v2','phase':'initialize','type':'luks2','readonly':False,
                       'credential_transport':'stdin-option','mapper_name_valid':True}
    def candidate(original,phase):
        return {'schema':1,'system':'Linux','boot':original['boot'],'scope':'helper-create-invocation-candidate',
            'launcher':launcher,'workflow':workflow,'crypto':original,'ancestry':[original,workflow,sudo,launcher],
            'helper_executable':executable,'crypto_executable':crypto_executable,'source':source,'source_fds':[],
            'policy':format_policy if phase=='format' else initialize_policy,'invocation_policy_proven':True,
            'format_completion_proven':False,'previous_format_absence':None if phase=='format' else absent(formatter)}
    roles={'workflow':workflow,'format':formatter,'initialize':initializer}
    proof={'schema':1,'system':'Linux','scope':'helper-create-original-roles-retired','boot':observer['boot'],
           'observer':observer,'caller':absent(launcher),'processes':{role:absent(p) for role,p in roles.items()},'source':source,
           'proofs':{'format':candidate(formatter,'format'),'initialize':candidate(initializer,'initialize')},
           'witnesses':{role:{'schema':1,'authority':'kernel-pidfd','observer':observer,'fd':fd,'pid':original['pid'],
                              'boot':original['boot'],'original_start_ticks':original['start_ticks'],'expected_uid':0}
                        for fd,(role,original) in enumerate(roles.items(),7)},
           'invocation_policy_proven':True,'create_success_proven':False}
    completed={'schema':1,'state':'completed','observation':proof,'retained':False,'resources_unproven':False,'pending':[]}
    return context,json.loads(json.dumps(ready)),json.loads(json.dumps(completed))


class HelperCreateFactControls(unittest.TestCase):
    def setUp(self):self.context,self.ready,self.completed=observer_facts()

    def valid(self,value):return helper_create_completed_valid(value,self.context,self.ready)

    def test_original_ready_and_complete_metadata_are_admitted_without_claiming_create_success(self):
        self.assertTrue(helper_create_ready_valid(self.ready,self.context,self.ready['guardian'],self.ready['launcher'],self.ready['deadline']))
        self.assertTrue(self.valid(self.completed));self.assertFalse(self.completed['observation']['create_success_proven'])
        changed=deepcopy(self.completed);changed['observation']['observer']['state']='S'
        self.assertTrue(self.valid(changed))

    def test_foreign_readiness_unknown_fields_and_nonroot_observer_refuse(self):
        for change in ({'schema':True},{'extra':'private'},{'scope':'anything'},{'deadline':'other'},
                       {'observer':self.ready['observer']|{'uids':[self.context['lock']['uid']]*4}},
                       {'launcher':self.ready['launcher']|{'start_ticks':999}},
                       {'observer':self.ready['observer']|{'namespaces':{}}}):
            self.assertFalse(helper_create_ready_valid(self.ready|change,self.context,self.ready['guardian'],self.ready['launcher'],self.ready['deadline']))

    def test_full_fixed_schema_rejects_unknown_private_fields_at_each_boundary(self):
        for location in ((),('observation',),('observation','source'),('observation','proofs','format'),
                         ('observation','proofs','format','policy'),('observation','proofs','format','crypto'),
                         ('observation','proofs','format','helper_executable'),('observation','witnesses','format')):
            value=deepcopy(self.completed);target=value
            for key in location:target=target[key]
            target['private']='must not publish'
            with self.subTest(location=location):self.assertFalse(self.valid(value))

    def test_retained_incomplete_or_falsely_claimed_product_success_refuses(self):
        for change in ({'retained':True},{'resources_unproven':True},{'pending':[{}]},{'schema':True},{'state':'eventual'}):
            self.assertFalse(self.valid(self.completed|change))
        value=deepcopy(self.completed);value['observation']['create_success_proven']=True
        self.assertFalse(self.valid(value))

    def test_missing_or_zombie_original_absence_cannot_become_retirement(self):
        for location in (('caller',),('processes','workflow'),('processes','format'),('processes','initialize'),
                         ('proofs','initialize','previous_format_absence')):
            value=deepcopy(self.completed);target=value['observation']
            for key in location[:-1]:target=target[key]
            target[location[-1]]=target[location[-1]]|{'state':'present','original_absent':False}
            with self.subTest(location=location):self.assertFalse(self.valid(value))

    def test_changed_source_native_options_or_package_identity_cannot_publish(self):
        changes=[(('source',),'inode',99),(('source',),'mode',0o100644),
                 (('proofs','format','policy'),'interactive_verification',True),
                 (('proofs','initialize','policy'),'readonly',True),
                 (('proofs','format','helper_executable'),'sha256','e'*64),
                 (('proofs','format','crypto_executable'),'path','/mutable/cryptsetup'),
                 (('proofs','initialize','workflow'),'start_ticks',999)]
        for location,key,change in changes:
            value=deepcopy(self.completed);target=value['observation']
            for name in location:target=target[name]
            target[key]=change
            with self.subTest(location=location,key=key):self.assertFalse(self.valid(value))

    def test_ancestry_requires_original_endpoints_parent_links_and_unique_members(self):
        for variant in ('missing-workflow','reparented','foreign-uid','duplicate'):
            value=deepcopy(self.completed);chain=value['observation']['proofs']['format']['ancestry']
            if variant=='missing-workflow':chain.pop(1)
            elif variant=='reparented':chain[1]['ppid']=999
            elif variant=='foreign-uid':chain[2]['uids']=[999]*4
            else:chain.insert(1,deepcopy(chain[1]))
            with self.subTest(variant=variant):self.assertFalse(self.valid(value))

    def test_process_handles_require_distinct_descriptors_original_births_and_the_same_observer(self):
        for changed in ({'fd':True},{'fd':7},{'original_start_ticks':999},{'expected_uid':True},
                        {'observer':self.ready['observer']|{'start_ticks':999}}):
            value=deepcopy(self.completed);value['observation']['witnesses']['format'].update(changed)
            with self.subTest(changed=changed):self.assertFalse(self.valid(value))

    def test_malformed_nested_values_are_refusals_instead_of_schema_exceptions(self):
        for location in (('source',),('proofs','format'),('proofs','initialize','ancestry'),('witnesses','format'),('processes',)):
            for malformed in (None,[],True,'invalid'):
                value=deepcopy(self.completed);target=value['observation']
                for name in location[:-1]:target=target[name]
                target[location[-1]]=malformed
                with self.subTest(location=location,value=malformed):self.assertFalse(self.valid(value))


if __name__=='__main__':unittest.main()


class FailedHelperStageTests(unittest.TestCase):
    def test_only_a_complete_failed_response_identifies_a_source(self):
        from lurker_lab.suites.interfaces.helper_create_facts import failed_create_source
        source = {'inode': 5}
        retirement = dict(source=source, invocation_policy_proven=True)
        observer = dict(valid=True, resources_unproven=False, retirement=retirement)
        response = dict(ok=False, response_valid=True, error_absent=False, credential_exposed=False)
        record = dict(status='completed', exit=0, retained=False, protocol_valid=True,
                      response=response, helper_create_lifetime=observer)
        self.assertEqual(failed_create_source(record), source)
        for changed in (dict(retained=True), dict(protocol_valid=False), dict(status='timeout'),
                        dict(response=response | dict(ok=True)), dict(helper_create_lifetime=None),
                        dict(helper_create_lifetime=observer | dict(resources_unproven=True))):
            self.assertIsNone(failed_create_source(record | changed))
