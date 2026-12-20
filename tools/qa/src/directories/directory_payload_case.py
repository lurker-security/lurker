"""Execute the native payload worker and verify its ordered case observations."""

import os

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.bsd.bsd_reader_admin import bounded_regular_file
from lurker_lab.suites.bundles import load_json
from .directory_payload import directory_payload_actions


def directory_payload_receipt(value, result, mount, phase, uid, gid):
    actions = directory_payload_actions(phase)
    if (not isinstance(value, dict) or set(value) != {'schema', 'pid', 'uid', 'gid', 'receipt'}
            or type(value['schema']) is not int or value['schema'] != 1
            or (value['pid'], value['uid'], value['gid']) != (result['process']['pid'], uid, gid)):
        raise ValueError('Directory payload receipt differs from its assigned worker')
    receipt = value['receipt']
    entries = receipt['actions']
    status = receipt['status']
    if (receipt['phase'] != phase or receipt['mount'] != mount or (receipt['uid'], receipt['gid']) != (uid, gid)
            or not entries or tuple(entry['id'] for entry in entries) != actions[:len(entries)]
            or any(entry['status'] != 'PASS' or entry['mount_before'] != mount or entry['mount_after'] != mount
                   for entry in entries[:-1])):
        raise ValueError('Directory payload receipt differs from its frozen actions or mount')
    last = entries[-1]
    if status == 'PASS' and len(entries) == len(actions) and receipt['first_failure'] is None and result['exit'] == 0:
        if last['status'] == 'PASS' and last['mount_before'] == mount and last['mount_after'] == mount:
            return entries
    if status == 'FAIL' and last['status'] == 'FAIL' and receipt['first_failure'] == last['id'] and result['exit'] == 1:
        return entries
    raise ValueError('Directory payload receipt has an invalid terminal state')


def execute_directory_payload(lifecycle, phase, mount):
    program = '''import hashlib,runpy,sys
with open(sys.argv[1],'rb') as stream:actual=hashlib.file_digest(stream,'sha256').hexdigest()
if actual!=sys.argv[2]:raise SystemExit(64)
sys.path.insert(0,sys.argv[1])
runpy.run_module('lurker_lab.suites.directories.directory_payload',run_name='__main__')
'''
    request = lifecycle.payload_request(phase, mount)
    argv = [lifecycle.inputs.tools['python'], '-I', '-S', '-B', '-c', program,
            str(lifecycle.inputs.tools_archive), lifecycle.inputs.tools_sha256]
    label = phase + '-payload'
    result = lifecycle.case.operation(label, argv, lifecycle.case.work, lifecycle.environment, timeout_seconds=300,
                                 control_input=json_bytes(request))
    first = label + '-' + directory_payload_actions(phase)[0]
    if result['status'] != 'completed' or lifecycle.case.retained:
        lifecycle.case.check(first, False, failure_reason='timeout')
    try:
        value = load_json(bounded_regular_file(result['log'], 1024**2))
        lifecycle.case.add_evidence(label + '-observation', value)
        entries = directory_payload_receipt(value, result, mount, phase, lifecycle.identity.uid, os.getgid())
    except (OSError, ValueError, KeyError, TypeError):
        lifecycle.case.check(first, False, log=result['published_log'])
    for entry in entries:
        lifecycle.case.check(label + '-' + entry['id'], entry['status'] == 'PASS')
