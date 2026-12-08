"""Synthetic birth-bound ancestry controls, without installed-product qualification."""

import unittest
from unittest.mock import patch

from lurker_lab.suites.linux_process_ancestry import linux_original_ancestry


class OriginalAncestryControls(unittest.TestCase):
    def setUp(self):
        self.parent={'pid':73,'ppid':70,'start_ticks':700,'state':'S','uids':[1000]*4,'boot':'original','namespaces':{}}
        self.child=self.parent|{'pid':74,'ppid':73,'start_ticks':701,'uids':[0]*4}
        self.processes={73:self.parent,74:self.child}
        self.enterContext(patch('os.geteuid',return_value=0))
        self.identity=self.enterContext(patch('lurker_lab.suites.linux_process_ancestry.linux_process_identity',
                                    side_effect=lambda pid:self.processes.get(pid,self.parent)))

    def test_direct_and_intermediate_original_ancestry_are_repeated_without_names(self):
        self.assertEqual(linux_original_ancestry(self.child,self.parent,1000),[self.child,self.parent])
        middle=self.child|{'pid':75,'start_ticks':702};self.processes[75]=middle
        child=self.child|{'ppid':75};self.processes[74]=child
        self.assertEqual(linux_original_ancestry(child,self.parent,1000),[child,middle,self.parent])

    def test_replaced_birth_foreign_uid_namespace_or_unrelated_parent_cannot_supply_ancestry(self):
        for change in ({'start_ticks':703},{'uids':[1001]*4},{'namespaces':{'mnt':'foreign'}},{'state':'Z'},{'boot':'other'}):
            self.processes[74]=self.child|change
            with self.assertRaises(ValueError):linux_original_ancestry(self.child,self.parent,1000)
        self.processes[74]=self.child|{'ppid':1}
        with self.assertRaises(ValueError):linux_original_ancestry(self.processes[74],self.parent,1000)

    def test_cycles_and_changed_repeated_observations_refuse(self):
        with self.assertRaises(ValueError):linux_original_ancestry(self.child|{'state':'Z'},self.parent,1000)
        self.processes[74]=self.child|{'ppid':74}
        with self.assertRaises(ValueError):linux_original_ancestry(self.processes[74],self.parent,1000)
        self.processes[74]=self.child
        original=self.identity.side_effect;calls=0
        def identity(pid):
            nonlocal calls
            if pid==74:calls+=1
            value=original(pid)
            return value|{'start_ticks':999} if pid==74 and calls>1 else value
        self.identity.side_effect=identity
        with self.assertRaises(ValueError):linux_original_ancestry(self.child,self.parent,1000)
