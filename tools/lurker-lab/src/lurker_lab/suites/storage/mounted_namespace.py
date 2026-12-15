"""Fixed mounted namespace actions with protected payload and durable receipts."""

import hashlib
import os
from pathlib import Path
import secrets

from lurker_lab.common.records import atomic_json, json_bytes
from lurker_lab.common.source import private_directory
from lurker_lab.suites.bundles import load_json
from .mounted_identity import MountGuard
from .mounted_payload import PayloadFailure, PayloadMismatch, payload_journal_path
from lurker_lab.suites.directories.namespace_directory import NamespaceDirectory, namespace_file_identity
from lurker_lab.common.checks.native_probe import native_query
from .payload_files import PayloadDirectory, appledouble_records
from .payload_spec import payload_expectations, verified_payloads


NAMESPACE_ACTIONS=('protected-before','create-test-directory','create-file','create-child-directory',
                   'create-child-file','rename-file','rename-child-directory','move-file-between-parents',
                   'remove-child-file','remove-moved-file','remove-child-directory','remove-test-directory',
                   'protected-after','phase-complete')
NAMESPACE_SHA256='488c7a2f21be6c2d7bcf5ad4d2e685040f46c739ccec81f03606f295d541fe13'
REVERSED_SHA256='687691b000de2c65f506367dc9e1fe7e7519e9dfe7ced39b0c49f5416786d477'
FREEBSD_EXFAT_MTIME_NS = 1_700_000_000 * 10**9


class NamespaceFailure(PayloadFailure):
    pass


def namespace_bytes():
    data=b'Lurker mounted namespace\0\n'+bytes(range(256))*128
    if (len(data)!=32794 or hashlib.sha256(data).hexdigest()!=NAMESPACE_SHA256
            or hashlib.sha256(data[::-1]).hexdigest()!=REVERSED_SHA256):
        raise ValueError('namespace input differs from its frozen identity')
    return data


def protected_payload_snapshot(guard, inputs, phase):
    expected=verified_payloads(inputs,phase)
    with PayloadDirectory(guard) as directory:
        names=directory.names();sidecars=appledouble_records(directory,names,expected)
        if names-set(sidecars)!=set(expected):raise PayloadMismatch({'protected_inventory_match':False})
        records={}
        for name,data in expected.items():
            observed,record=directory.read(name)
            if observed!=data:raise PayloadMismatch({'protected_file':name,'record':record,'byte_match':False})
            records[name]=record
        return {'root':directory.original,'files':records,'appledouble':sidecars,'all_bytes_match':True}


def run_namespace_phase(guard, inputs, payload_phase, journal, *, inner_filesystem=None):
    payload_expectations(payload_phase)
    if not isinstance(guard,MountGuard) or os.geteuid()==0:
        raise ValueError('mounted namespace requires its login-user native mount guard')
    journal=payload_journal_path(guard,journal)
    private_directory(journal.parent);journal.mkdir(mode=0o700)
    mount=guard.check(True)
    # The native FreeBSD exFAT driver discards the fractional second on rename.
    exfat = (mount['system'], mount.get('filesystem'), inner_filesystem) == ('FreeBSD', 'fusefs', 'exfat')
    mtime_ns = FREEBSD_EXFAT_MTIME_NS if exfat else None
    name='lurker-namespace-'+secrets.token_hex(12)
    claim={'schema':1,'phase':'namespace','payload_phase':payload_phase,'mount':mount,
           'uid':os.getuid(),'gid':os.getgid(),'groups':os.getgroups(),'pid':os.getpid(),
           'directory':name,'actions':list(NAMESPACE_ACTIONS),'expected_payload':payload_expectations(payload_phase)}
    atomic_json(journal/'intent.json',claim)
    process=native_query(journal,'process-birth',['/bin/ps','-p',str(os.getpid()),'-o','lstart='],timeout=30,limit=4096)
    signature=Path(process['stdout']['path']).read_text().strip()
    if process['exit']!=0 or Path(process['stderr']['path']).stat().st_size or not signature or len(signature)>128:
        raise ValueError('mounted namespace worker has no native birth identity')
    claim.update(signature=signature,signature_tz='UTC')
    atomic_json(journal/'claim.json',claim)
    receipt={'schema':1,'phase':'namespace','status':'RUNNING','claim_sha256':hashlib.sha256(json_bytes(claim)).hexdigest(),
             'uid':claim['uid'],'gid':claim['gid'],'groups':claim['groups'],'mount':mount,'directory':name,
             'namespace_directory_remaining':False,'protected_unchanged':False,'actions':[],'first_failure':None}
    parent=child=None
    files={};before=None

    def action(identifier, operation):
        if identifier!=NAMESPACE_ACTIONS[len(receipt['actions'])]:raise ValueError('namespace action is out of order')
        entry={'id':identifier,'status':'RUNNING'};receipt['actions'].append(entry)
        atomic_json(journal/'state.json',receipt)
        try:
            entry['mount_before']=guard.check(True)
            entry['observation']=operation()
            entry['mount_after']=guard.check(True)
            entry['status']='PASS'
            atomic_json(journal/'state.json',receipt)
            return entry['observation']
        except BaseException as error:
            entry.update(status='FAIL',error_type=type(error).__name__)
            if isinstance(error,OSError) and type(error.errno) is int and 0<error.errno<=4095:
                entry['errno']=error.errno
            if isinstance(error,PayloadMismatch):entry['observation']=error.observation
            receipt.update(status='FAIL',first_failure=identifier,preserve_fixture=True)
            atomic_json(journal/'state.json',receipt);atomic_json(journal/'result.json',receipt)
            raise NamespaceFailure(receipt) from error

    def create_parent():
        nonlocal parent
        receipt['namespace_directory_remaining']=None
        parent=NamespaceDirectory(guard,name)
        receipt['namespace_directory_remaining']=True
        return {'root':parent.original,'requested_mode':0o700,'parent_synced':True}

    def create_child():
        nonlocal child
        child=NamespaceDirectory(parent,'directory.before')
        return {'root':child.original,'requested_mode':0o700,'parent_synced':True}

    def create_file(directory,name,data):
        record=directory.create(name,data,mtime_ns=mtime_ns);directory.sync()
        return record|{'parent_synced':True,'requested_mode':0o600}

    def rename_child():
        result=child.rename_self('directory.after')
        descriptor,data,record=child.verified_file('child.bin',files['child'])
        os.close(descriptor)
        if data!=namespace_bytes()[::-1]:raise PayloadMismatch({'renamed_child_bytes_match':False})
        return result|{'child':record,'child_bytes_match':True}

    def remove_parent():
        receipt['namespace_directory_remaining']=None
        observation=parent.remove_self()
        receipt['namespace_directory_remaining']=False
        return observation

    def protect_after():
        after=protected_payload_snapshot(guard,inputs,payload_phase)
        receipt['protected_after']=after

        def identity(snapshot):
            return snapshot | {'files': {filename: namespace_file_identity(mount, record)
                                         for filename, record in snapshot['files'].items()}}

        if json_bytes(identity(after)) != json_bytes(identity(before)):
            raise PayloadMismatch({'protected_metadata_and_bytes_match':False,'after':after})
        receipt['protected_unchanged']=True
        return after

    try:
        before=action('protected-before',lambda:protected_payload_snapshot(guard,inputs,payload_phase))
        receipt['protected_before']=before
        action('create-test-directory',create_parent)
        files['original']=action('create-file',lambda:create_file(parent,'before.bin',namespace_bytes()))
        action('create-child-directory',create_child)
        files['child']=action('create-child-file',lambda:create_file(child,'child.bin',namespace_bytes()[::-1]))
        files['renamed']=action('rename-file',lambda:parent.rename_file('before.bin',parent,'after.bin',files['original']))
        action('rename-child-directory',rename_child)
        files['moved']=action('move-file-between-parents',lambda:parent.rename_file(
            'after.bin',child,'moved.bin',files['renamed'],after_rename=True))
        action('remove-child-file',lambda:child.remove_file('child.bin',files['child']))
        action('remove-moved-file',lambda:child.remove_file('moved.bin',files['moved'],after_rename=True))
        action('remove-child-directory',lambda:child.remove_self())
        action('remove-test-directory',remove_parent)
        action('protected-after',protect_after)
        action('phase-complete',lambda:{'protected_unchanged':True,'test_directory_absent':True})
        receipt['status']='PASS'
        atomic_json(journal/'state.json',receipt);atomic_json(journal/'result.json',receipt)
        return load_json(json_bytes(receipt))
    finally:
        if child is not None:child.close()
        if parent is not None:parent.close()
