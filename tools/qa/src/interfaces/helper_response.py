"""Project one private OperationResponse into fixed facts without retaining its text."""

from lurker_lab.suites.bundles import load_json


HELPER_LEVELS={'raw_stdout','raw_stderr','message','detail','success','warning','error','progress'}


def helper_response_facts(stdout, stderr, credentials=()):
    facts={'response_valid':False,'ok':None,'error_absent':None,'log_entries':None,
           'stderr_empty':stderr==b'','credential_exposed':False}
    if type(stdout) is not bytes or type(stderr) is not bytes or len(stdout)>65536 or len(stderr)>65536:
        return facts
    if any(secret in stdout or secret in stderr for secret in credentials):facts['credential_exposed']=True
    try:value=load_json(stdout)
    except (ValueError,UnicodeError,RecursionError):return facts
    if isinstance(value, dict) and 'session_update' in value:
        update = value.pop('session_update')
        if not isinstance(update, dict) or set(update) not in ({'Opened'}, {'Closed'}):
            return facts
    if (not isinstance(value,dict) or set(value)!={'ok','logs','error'} or type(value['ok']) is not bool
            or not isinstance(value['logs'],list) or len(value['logs'])>4096
            or (value['error'] is not None and not isinstance(value['error'],str))):
        return facts
    for entry in value['logs']:
        if (not isinstance(entry,dict) or set(entry)!={'level','message'}
                or not isinstance(entry['level'],str) or entry['level'] not in HELPER_LEVELS
                or not isinstance(entry['message'],str)):
            return facts
    # JSON can escape a credential that did not occur literally on the wire.
    # Inspect decoded text in memory, but publish neither log nor error text.
    decoded=[value['error'] or '',*[entry['message'] for entry in value['logs']]]
    facts['credential_exposed'] |= any(secret.decode('ascii') in text for secret in credentials for text in decoded)
    if not value['ok'] and not facts['credential_exposed'] and value['error']:
        from .product_errors import error_terms
        terms = error_terms(value['error'].encode('utf-8', 'replace'))
        if terms:
            facts['error_terms'] = terms
    facts.update(response_valid=True,ok=value['ok'],error_absent=value['error'] is None,log_entries=len(value['logs']))
    return facts
