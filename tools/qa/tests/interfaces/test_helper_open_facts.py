"""Pure metadata refusal controls; no installed Lurker operations run here."""

from copy import deepcopy
import os
import unittest

from lurker_lab.suites.interfaces.helper_open_facts import helper_open_completed_valid, helper_open_ready_valid, validate_helper_open_context
from interfaces.test_helper_create_facts import observer_facts


def open_observer_facts(context=None,guardian=None,launcher=None,phase=0):
    context,ready,create=observer_facts(context,guardian,launcher);ready['scope']='helper-open-observer-ready'
    original=create['observation'];candidate=original['proofs']['format'];launcher=ready['launcher']
    source=original['source']|{'uid':context['lock']['uid'],'gid':launcher['gids'][0]}
    opening={'schema':1,'image':'/srv/build/lurker/protected/lab/storage-fixtures/'+('a'*32)+'/source/image','source':source,'phase':phase}
    loop={'schema':1,'system':'Linux','boot':context['lock']['boot'],'image':opening['image'],'source':source,
        'loop':'/dev/loop7','device':source['device'],'inode':source['inode'],'offset':0,'size_limit':0,'number':7,
        'readonly':False,'autoclear':True,'direct_io':False,'bytes':source['bytes'],'block_device':os.makedev(7,7)}
    client_peer={'schema':1,'socket_inode':100,'peer_inode':101,'cookie':[1,2],'uid':0,'type':'stream','state':'established','shutdown':0}
    helper_peer=client_peer|{'socket_inode':101,'peer_inode':100,'cookie':[3,4]}
    lease={'schema':1,'system':'Linux','boot':context['lock']['boot'],'source':source,'loop':deepcopy(loop),
        'client':candidate['workflow'],'helper':candidate['crypto'],'launcher':launcher,'executable':candidate['helper_executable'],
        'ancestry':candidate['ancestry'][1:],'source_fds':[3],'loop_fds':[4],
        'control':{'client_fd':5,'helper_fd':6,'client':client_peer,'helper':helper_peer},
        'endpoint':{'path':'/run/lurker-run/0/loop-'+('b'*32)+'/control.sock','parent_device':2049,'parent_inode':123,
            'socket_device':2049,'socket_inode':124,'uid':0},'watcher':None}
    proof={'schema':1,'system':'Linux','scope':'helper-open-original-roles-retired','boot':context['lock']['boot'],
        'observer':ready['observer'],'caller':original['caller'],
        'processes':{'workflow':original['processes']['workflow'],'lease':original['processes']['format']},
        'source':source,'phase':phase,'proof':loop|{'lease':lease},
        'witnesses':{'workflow':original['witnesses']['workflow'],'lease':original['witnesses']['format']},
        'source_lease_proven':True,'mounted_source_proven':False}
    completed={'schema':1,'state':'completed','observation':proof,'retained':False,'resources_unproven':False,'pending':[]}
    # Real JSON has independent records, with no aliases for mutation controls.
    import json
    return context,deepcopy(opening),ready,json.loads(json.dumps(completed))


class HelperOpenFactControls(unittest.TestCase):
    def setUp(self):self.context,self.opening,self.ready,self.completed=open_observer_facts()

    def valid(self,value):return helper_open_completed_valid(value,self.context,self.opening,self.ready)

    def test_original_ready_and_retired_pair_are_accepted_without_mount_credit(self):
        self.assertTrue(helper_open_ready_valid(self.ready,self.context,self.ready['guardian'],self.ready['launcher'],self.ready['deadline']))
        self.assertTrue(self.valid(self.completed));self.assertFalse(self.completed['observation']['mounted_source_proven'])
        for phase in range(3):
            context,opening,ready,completed=open_observer_facts(phase=phase)
            self.assertTrue(helper_open_completed_valid(completed,context,opening,ready))

    def test_root_lease_rejects_the_old_temporary_runtime(self):
        endpoint = self.completed['observation']['proof']['lease']['endpoint']
        endpoint['path'] = endpoint['path'].replace('/run/lurker-run/0', '/tmp/lurker/0/lurker-run')
        self.assertFalse(self.valid(self.completed))
        endpoint['path'] = endpoint['path'].replace('/0/', '/1000/')
        self.assertFalse(self.valid(self.completed))

    def test_context_is_fixed_and_cannot_change_source_paths_or_order(self):
        frozen=validate_helper_open_context(self.opening);self.assertEqual(frozen,self.opening)
        self.opening['source']['inode']=99;self.assertNotEqual(frozen,self.opening)
        for change in ({'phase':True},{'phase':3},{'schema':True},{'command':'arbitrary'},
                       {'image':'/tmp/image'},{'source':frozen['source']|{'bytes':True}},
                       {'source':frozen['source']|{'uid':0}}):
            with self.subTest(change=change),self.assertRaises(ValueError):validate_helper_open_context(frozen|change)

    def test_create_or_foreign_readiness_cannot_admit_an_open(self):
        for change in ({'scope':'helper-create-observer-ready'},{'extra':'private'},
                       {'observer':self.ready['observer']|{'uids':[self.context['lock']['uid']]*4}}):
            self.assertFalse(helper_open_ready_valid(self.ready|change,self.context,self.ready['guardian'],self.ready['launcher'],self.ready['deadline']))

    def test_unknown_fields_are_refused_at_every_publishable_boundary(self):
        locations=((),('observation',),('observation','source'),('observation','proof'),('observation','proof','source'),
            ('observation','proof','lease'),('observation','proof','lease','source'),('observation','proof','lease','loop'),
            ('observation','proof','lease','client'),('observation','proof','lease','helper'),
            ('observation','proof','lease','executable'),('observation','proof','lease','control'),
            ('observation','proof','lease','control','client'),('observation','proof','lease','control','helper'),
            ('observation','proof','lease','endpoint'),('observation','witnesses','lease'),('observation','processes','lease'))
        for location in locations:
            value=deepcopy(self.completed);target=value
            for name in location:target=target[name]
            target['private']='must not publish'
            with self.subTest(location=location):self.assertFalse(self.valid(value))

    def test_changed_loop_source_private_mode_or_mount_claim_refuses(self):
        for location,key,change in ((('source',),'inode',99),((),'phase',1),((),'phase',True),
                ((),'mounted_source_proven',True),(('proof',),'block_device',os.makedev(7,8)),
                (('proof',),'readonly',True),(('proof',),'autoclear',False),(('proof',),'number',True),
                (('proof',),'offset',512),(('proof','lease','source'),'mode',0o100644),
                (('proof','lease','executable'),'sha256','e'*64)):
            value=deepcopy(self.completed);target=value['observation']
            for name in location:target=target[name]
            target[key]=change
            with self.subTest(location=location,key=key):self.assertFalse(self.valid(value))

    def test_changed_control_peer_fd_sets_or_endpoint_cannot_publish(self):
        for location,key,change in ((('control','client'),'peer_inode',999),(('control','helper'),'uid',1000),
                (('control','client'),'cookie',[0,0]),(('control',),'helper_fd',3),
                ((),'source_fds',[]),((),'source_fds',[True]),((),'loop_fds',[3]),
                (('endpoint',),'path','/run/lurker-run/1000/loop-'+('b'*32)+'/control.sock'),(('endpoint',),'uid',True)):
            value=deepcopy(self.completed);target=value['observation']['proof']['lease']
            for name in location:target=target[name]
            target[key]=change
            with self.subTest(location=location,key=key):self.assertFalse(self.valid(value))

    def test_original_ancestry_parent_roles_and_births_are_required(self):
        for variant in ('foreign-uid','missing-root','reparented-helper','reused-launcher','duplicate'):
            value=deepcopy(self.completed);lease=value['observation']['proof']['lease'];chain=lease['ancestry']
            if variant=='foreign-uid':chain[1]['uids']=[999]*4
            elif variant=='missing-root':chain.pop(0)
            elif variant=='reparented-helper':lease['helper']['ppid']=999
            elif variant=='reused-launcher':lease['launcher']['start_ticks']=999
            else:chain.insert(1,deepcopy(chain[1]))
            with self.subTest(variant=variant):self.assertFalse(self.valid(value))

    def test_absence_and_distinct_original_kernel_handles_are_required(self):
        for role in ('workflow','lease'):
            value=deepcopy(self.completed);value['observation']['processes'][role].update(state='present',original_absent=False)
            self.assertFalse(self.valid(value))
        for change in ({'fd':7},{'fd':True},{'original_start_ticks':999},{'expected_uid':True},
                       {'observer':self.ready['observer']|{'start_ticks':999}}):
            value=deepcopy(self.completed);value['observation']['witnesses']['lease'].update(change)
            with self.subTest(change=change):self.assertFalse(self.valid(value))

    def test_retained_or_incomplete_frames_do_not_become_completion(self):
        for change in ({'state':'eventual'},{'schema':True},{'retained':True},{'resources_unproven':True},{'pending':[{}]}):
            self.assertFalse(self.valid(self.completed|change))

    def test_malformed_nested_values_return_false_instead_of_raising(self):
        for location in (('source',),('proof',),('proof','lease'),('proof','lease','ancestry'),
                ('proof','lease','control'),('proof','lease','source_fds'),('witnesses','lease'),('processes',)):
            for malformed in (None,[],True,'invalid',{}):
                value=deepcopy(self.completed);target=value['observation']
                for name in location[:-1]:target=target[name]
                target[location[-1]]=malformed
                with self.subTest(location=location,value=malformed):self.assertFalse(self.valid(value))


if __name__=='__main__':unittest.main()
