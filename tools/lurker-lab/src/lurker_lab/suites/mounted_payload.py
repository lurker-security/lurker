"""Fixed mounted payload phases with durable ordered, credential-free facts."""

import hashlib
import os
from pathlib import Path
from traceback import walk_tb

from lurker_lab.common.records import atomic_json, json_bytes
from lurker_lab.common.source import private_directory
from .bundles import load_json
from .mounted_identity import MountGuard
from .mount_paths import open_mount_directory
from .native_probe import native_query
from .payload_files import PayloadDirectory, appledouble_records
from .payload_spec import PAGE_APPEND, SECOND, payload_expectations, verified_payloads


INITIAL_NAMES = ('bitcoin.pdf','ethereum.pdf','transformer.pdf','page.txt')
FINAL_NAMES = (*INITIAL_NAMES,'second.txt')


def payload_actions(phase):
    payload_expectations(phase)
    steps = ['pinned-inputs','create-directory' if phase=='write' else 'open-directory']
    if phase=='write':
        steps += ['write-'+name.replace('.','-') for name in INITIAL_NAMES]
    elif phase=='append':
        steps += ['initial-inventory']+['initial-'+name.replace('.','-') for name in INITIAL_NAMES]
        steps += ['append-page-txt','create-second-txt']
    if phase!='verify':steps += ['sync-payload-directory','sync-mount-root']
    steps += ['verify-inventory']+['verify-'+name.replace('.','-') for name in (INITIAL_NAMES if phase=='write' else FINAL_NAMES)]
    return (*steps,'phase-complete')


class PayloadFailure(ValueError):
    def __init__(self, receipt):
        super().__init__('mounted payload phase failed')
        self.receipt = load_json(json_bytes(receipt))


class PayloadMismatch(ValueError):
    def __init__(self, observation):
        super().__init__('mounted payload differs from the fixed bytes')
        self.observation = observation


def payload_journal_path(guard, value):
    journal=Path(value)
    if (not journal.is_absolute() or str(journal)!=str(value) or journal.parent != journal.parent.resolve(strict=True)
            or journal.is_relative_to(Path(guard.path))):
        raise ValueError('payload journal must be canonical and outside the tested mount')
    guard.check()
    parent=open_mount_directory(str(journal.parent))
    try:
        if os.fstat(parent).st_dev == os.fstat(guard.descriptor).st_dev:
            raise ValueError('payload journal must use a different filesystem from the tested mount')
    finally:os.close(parent)
    return journal


def run_payload_phase(guard, inputs, phase, journal):
    planned = payload_actions(phase)
    if not isinstance(guard,MountGuard) or os.geteuid()==0:
        raise ValueError('mounted payload phase requires its login-user native mount guard')
    journal = payload_journal_path(guard,journal)
    private_directory(journal.parent)
    journal.mkdir(mode=0o700)
    mount = guard.check(writable=phase!='verify')
    claim = {'schema':1,'phase':phase,'uid':os.getuid(),'gid':os.getgid(),'pid':os.getpid(),
             'mount':mount,'actions':list(planned),'inputs':payload_expectations('write')}
    atomic_json(journal/'intent.json',claim)
    birth = native_query(journal,'process-birth',['/bin/ps','-p',str(os.getpid()),'-o','lstart='],timeout=30,limit=4096)
    signature = Path(birth['stdout']['path']).read_text().strip()
    if birth['exit']!=0 or Path(birth['stderr']['path']).stat().st_size or not signature or len(signature)>128:
        raise ValueError('mounted payload worker has no native birth identity')
    claim.update(signature=signature,signature_tz='UTC')
    atomic_json(journal/'claim.json',claim)
    receipt = {'schema':1,'phase':phase,'status':'RUNNING','claim_sha256':hashlib.sha256(json_bytes(claim)).hexdigest(),
               'uid':claim['uid'],'gid':claim['gid'],'mount':mount,'actions':[],'files':{},'first_failure':None}
    directory,initial,final = None,None,None

    def action(identifier, operation, writable=False):
        if identifier != planned[len(receipt['actions'])]:
            raise ValueError('mounted payload attempted an action out of order')
        entry = {'id':identifier,'status':'RUNNING'}
        receipt['actions'].append(entry)
        atomic_json(journal/'state.json',receipt)
        try:
            entry['mount_before'] = guard.check(writable)
            entry['observation'] = operation()
            entry['mount_after'] = guard.check(writable)
            entry['status'] = 'PASS'
            atomic_json(journal/'state.json',receipt)
            return entry['observation']
        except BaseException as error:
            entry.update(status='FAIL',error_type=type(error).__name__)
            if isinstance(error, OSError) and type(error.errno) is int:
                entry['errno'] = error.errno
            for frame, line in walk_tb(error.__traceback__):
                module = frame.f_globals.get('__name__', '')
                if module in {'lurker_lab.suites.payload_files', 'lurker_lab.suites.mounted_identity'}:
                    entry['failed_check'] = {'module': module.rsplit('.', 1)[1], 'function': frame.f_code.co_name, 'line': line}
            if isinstance(error,PayloadMismatch):entry['observation']=error.observation
            receipt.update(status='FAIL',first_failure=identifier)
            atomic_json(journal/'state.json',receipt)
            atomic_json(journal/'result.json',receipt)
            raise PayloadFailure(receipt) from error

    def prepare_inputs():
        nonlocal initial,final
        initial = verified_payloads(inputs,'write')
        final = verified_payloads(inputs,phase)
        return {'verified':True,'expected':payload_expectations('write')}

    def open_directory():
        nonlocal directory
        directory = PayloadDirectory(guard,create=phase=='write')
        return directory.check(writable=phase=='write')

    def inventory(expected):
        names=directory.names()
        allowed=appledouble_records(directory,names,expected)
        if names-set(allowed) != set(expected):
            raise PayloadMismatch({'inventory_match':False,'observed_entries':len(names),
                                   'expected_entries':len(expected),'missing_expected':sorted(set(expected)-names),
                                   'unexpected_entries':len(names-set(expected)-set(allowed))})
        return {'inventory_match':True,'payload_entries':len(expected),'appledouble':allowed}

    def verify(name, expected):
        data,observed=directory.read(name)
        receipt['files'][name]=observed
        observation=observed|{'byte_match':data==expected,'expected':{'bytes':len(expected),'sha256':hashlib.sha256(expected).hexdigest()}}
        if data!=expected:raise PayloadMismatch(observation)
        return observation

    try:
        action('pinned-inputs',prepare_inputs)
        action('create-directory' if phase=='write' else 'open-directory',open_directory,phase=='write')
        if phase=='write':
            for name in INITIAL_NAMES:
                action('write-'+name.replace('.','-'),lambda name=name:directory.create(name,initial[name]),True)
        elif phase=='append':
            action('initial-inventory',lambda:inventory(initial))
            for name in INITIAL_NAMES:
                action('initial-'+name.replace('.','-'),lambda name=name:verify(name,initial[name]))
            action('append-page-txt',lambda:directory.append('page.txt',PAGE_APPEND,receipt['files']['page.txt']),True)
            action('create-second-txt',lambda:directory.create('second.txt',SECOND),True)
        if phase!='verify':
            action('sync-payload-directory',lambda:directory.sync() or {'synced':True},True)
            action('sync-mount-root',lambda:directory.sync(root=True) or {'synced':True},True)
        action('verify-inventory',lambda:inventory(final))
        for name in INITIAL_NAMES if phase=='write' else FINAL_NAMES:
            action('verify-'+name.replace('.','-'),lambda name=name:verify(name,final[name]))
        action('phase-complete',lambda:{'files':len(final),'all_bytes_match':True})
        receipt['status']='PASS'
        atomic_json(journal/'state.json',receipt)
        atomic_json(journal/'result.json',receipt)
        return load_json(json_bytes(receipt))
    finally:
        if directory is not None:directory.close()
