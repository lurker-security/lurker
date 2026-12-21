"""Admit only the fixed credential-free private helper observation schema."""

from pathlib import Path
import os
import re
import stat

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.schema import timestamp
from lurker_lab.suites.storage.storage_helper_input import helper_input_proof_valid
from .helper_create_client import validate_helper_create_context
from .helper_create_facts import helper_create_completed_valid,helper_create_ready_valid
from .helper_open_facts import helper_open_completed_valid,helper_open_ready_valid,validate_helper_open_context


def private_process_identity(value):
    return (isinstance(value,dict) and set(value)=={'pid','signature','signature_tz'}
            and type(value['pid']) is int and value['pid']>0 and value['signature_tz']=='UTC'
            and isinstance(value['signature'],str)
            and re.fullmatch(r'[A-Z][a-z]{2} [A-Z][a-z]{2} +[0-9]{1,2} [0-9]{2}:[0-9]{2}:[0-9]{2} [0-9]{4}',value['signature']) is not None)


def private_observation_record(path):
    try:
        descriptor=os.open(path,os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            info=os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or not 1<=info.st_size<=65536:return None
            data=bytearray()
            while len(data)<=info.st_size:
                chunk=os.read(descriptor,info.st_size+1-len(data))
                if not chunk:break
                data.extend(chunk)
            if len(data)!=info.st_size:return None
            return load_json(bytes(data))
        finally:os.close(descriptor)
    except (OSError,ValueError,UnicodeError,RecursionError):return None


def admit_private_json_result(value, root, guardian, deadline, child, *, helper_admission=None, helper_create=None, helper_open=None):
    if helper_create is not None and helper_open is not None:return False
    fields='schema status exit protocol_valid protocol_error response guardian process retained input_complete output_eof started ended deadline duration_ms captured_native_bytes log output_policy'.split()
    if helper_admission is not None:fields+=['helper_input','helper_input_processes']
    if helper_create is not None:fields+=['helper_create_lifetime','helper_create_processes']
    if helper_open is not None:fields+=['helper_open_lifetime','helper_open_processes']
    if (not isinstance(value,dict) or set(value)!=set(fields) or type(value['schema']) is not int or value['schema']!=1
            or not private_process_identity(guardian) or not private_process_identity(child)
            or json_bytes(value['guardian'])!=json_bytes(guardian) or json_bytes(value['process'])!=json_bytes(child)
            or guardian['pid']==child['pid'] or value['deadline']!=deadline
            or value['log']!=str(Path(root)/'private-json.log') or value['output_policy']!='withhold'
            or any(type(value[name]) is not bool for name in ('protocol_valid','retained','input_complete','output_eof'))
            or (value['exit'] is not None and (type(value['exit']) is not int or not -255<=value['exit']<=255))
            or type(value['duration_ms']) is not int or value['duration_ms']<0
            or type(value['captured_native_bytes']) is not int or not 0<=value['captured_native_bytes']<=2*1024*1024):
        return False
    try:
        if timestamp(value['started'])>timestamp(value['ended']):return False
        timestamp(deadline)
    except (ValueError,TypeError):return False
    errors={None,'deadline','input-closed','input-incomplete','output-limit','credential-exposed','helper-response-invalid',
            'helper-input-refused','helper-create-input-refused','helper-create-unproven','helper-open-input-refused','helper-open-unproven'}
    if not isinstance(value['protocol_error'],(str,type(None))) or value['protocol_error'] not in errors:return False
    status='timeout' if value['protocol_error']=='deadline' else 'protocol-error' if value['protocol_error'] else 'completed'
    if value['status']!=status or value['protocol_valid']!=(value['protocol_error'] is None):return False
    facts=value['response']
    if isinstance(facts, dict) and 'error_terms' in facts:
        from .product_errors import valid_terms
        if (not valid_terms(facts['error_terms']) or facts.get('ok') is not False
                or facts.get('error_absent') is not False or facts.get('credential_exposed') is not False):
            return False
        facts = {name: value for name, value in facts.items() if name != 'error_terms'}
    if (not isinstance(facts,dict) or set(facts)!={'response_valid','ok','error_absent','log_entries','stderr_empty','credential_exposed'}
            or any(type(facts[name]) is not bool for name in ('response_valid','stderr_empty','credential_exposed'))):
        return False
    if facts['response_valid']:
        if (type(facts['ok']) is not bool or type(facts['error_absent']) is not bool
                or type(facts['log_entries']) is not int or not 0<=facts['log_entries']<=4096):return False
    elif any(facts[name] is not None for name in ('ok','error_absent','log_entries')):return False
    if value['protocol_valid'] and (not facts['response_valid'] or facts['credential_exposed'] or value['retained']
                                    or not value['input_complete'] or not value['output_eof'] or value['exit'] is None):
        return False
    if helper_admission is not None:
        proof=value['helper_input'];processes=value['helper_input_processes']
        if (not isinstance(processes,list) or len(processes)>16 or any(not private_process_identity(item) for item in processes)
                or (processes and value['retained'] is not True)):return False
        if proof is None:
            if value['protocol_valid'] or value['input_complete'] or value['protocol_error']!='helper-input-refused':return False
        else:
            native_guardian=private_observation_record(Path(root)/'native-guardian.json')
            native_child=private_observation_record(Path(root)/'native-child.json')
            if (not isinstance(native_guardian,dict) or not isinstance(native_child,dict)
                    or native_guardian.get('pid')!=guardian['pid'] or native_child.get('pid')!=child['pid']
                    or not helper_input_proof_valid(proof,helper_admission,native_guardian,native_child)):return False
    elif value['protocol_error']=='helper-input-refused':return False
    for kind,activity,validator in (('create',helper_create,validate_helper_create_context),('open',helper_open,validate_helper_open_context)):
        if activity is None:
            if value['protocol_error'] in {'helper-'+kind+'-input-refused','helper-'+kind+'-unproven'}:return False
            continue
        try:validator(activity)
        except (TypeError,ValueError):return False
        if helper_admission is None:return False
        observed=value['helper_'+kind+'_lifetime'];processes=value['helper_'+kind+'_processes']
        if (not isinstance(processes,list) or len(processes)>1 or any(not private_process_identity(item) for item in processes)
                or (processes and value['retained'] is not True)):return False
        if observed is None:
            if (value['protocol_valid'] or value['input_complete'] or value['retained'] is not True
                    or value['protocol_error'] not in {'helper-input-refused','helper-'+kind+'-input-refused'}):return False
        elif not helper_lifetime_observation_valid(observed,helper_admission,root,guardian,child,deadline,
                helper_open=activity if kind=='open' else None):return False
        elif not observed['valid'] and (value['protocol_valid'] or value['retained'] is not True):return False
    return True


def helper_create_observation_valid(value,context,root,guardian,child,deadline):
    return helper_lifetime_observation_valid(value,context,root,guardian,child,deadline)


def helper_lifetime_observation_valid(value,context,root,guardian,child,deadline,*,helper_open=None):
    ready_valid=helper_create_ready_valid if helper_open is None else helper_open_ready_valid
    completed_valid=(helper_create_completed_valid if helper_open is None else
        lambda completed,context,ready:helper_open_completed_valid(completed,context,helper_open,ready))
    try:
        if (not isinstance(value,dict) or set(value)!={'schema','valid','ready','retirement','process','error','resources_unproven'}
                or type(value['schema']) is not int or value['schema']!=1 or type(value['valid']) is not bool
                or value['resources_unproven'] is not (not value['valid'])
                or value['process'] is not None and not private_process_identity(value['process'])):return False
        errors={None,'observer-ready-invalid','observer-extra-frame','observer-retirement-invalid','observer-stderr',
                'observer-output-limit','observer-frame-invalid','observer-frame-limit','observer-input-incomplete',
                'observer-birth-unavailable','observer-ready-unavailable','observer-finish-unavailable','observer-completion-unconfirmed'}
        if not isinstance(value['error'],(str,type(None))) or value['error'] not in errors:return False
        native_guardian=private_observation_record(Path(root)/'native-guardian.json')
        native_child=private_observation_record(Path(root)/'native-child.json')
        if (not isinstance(native_guardian,dict) or not isinstance(native_child,dict)
                or native_guardian.get('pid')!=guardian['pid'] or native_child.get('pid')!=child['pid']):return False
        if value['ready'] is not None and not ready_valid(value['ready'],context,native_guardian,native_child,deadline):return False
        if value['valid']:
            completed={'schema':1,'state':'completed','observation':value['retirement'],'retained':False,'resources_unproven':False,'pending':[]}
            return (value['process'] is not None and value['error'] is None and value['ready'] is not None
                    and completed_valid(completed,context,value['ready']))
        return value['retirement'] is None
    except (KeyError,ValueError,TypeError,RecursionError):return False
