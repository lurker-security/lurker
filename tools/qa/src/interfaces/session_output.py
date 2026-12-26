"""Check CLI session listings in memory. Only the comparison is public."""

import re

from lurker_lab.common.records import load_json


SESSION_LISTS = ('session-text', 'session-json')
HEADER = 'STATE               KIND       METHOD       SOURCE  MOUNTPOINT'
ROW = re.compile(r'(Mounted|Opened)(?: \(Suspended\))? +(Vault|Directory) +[^\s/][^/]* /.*  (/.*|—)')


def session_rows(output, *, allow_mapper=False):
    if type(output) is not bytes or not 0 < len(output) <= 1024**2 or b'\0' in output:
        raise ValueError('Session list is absent or exceeds its bound')
    rows = load_json(output)
    if not isinstance(rows, list):
        raise ValueError('Expected the full session list')
    seen = set()
    for row in rows:
        if not isinstance(row, dict) or row.get('state') not in ('Mounted', 'Opened', 'Mounted (Suspended)', 'Opened (Suspended)'):
            raise ValueError('Unknown session state')
        source, target = row.get('source_path'), row.get('mountpoint')
        if allow_mapper and 'source_path' in row and source is None:
            # The CLI displays the mapper when Linux cannot identify its source.
            source = row.get('mapper_path')
        if (not isinstance(source, str) or not source.startswith('/') or
                (target is not None and (not isinstance(target, str) or not target.startswith('/'))) or
                row['state'].startswith('Mounted') != (target is not None)):
            raise ValueError('Invalid session paths')
        if (source, target) in seen:
            raise ValueError('Repeated session')
        seen.add((source, target))
    return rows


def valid_session_list(output, profile):
    try:
        if profile == 'session-json':
            return all(row.get('kind') in ('Directory', 'Vault') and isinstance(row.get('method'), str)
                       and row['method'].strip() and 'mountpoint' in row
                       for row in session_rows(output, allow_mapper=True))
        lines = output.decode('utf-8').splitlines()
        if lines == ['No active sessions.']:
            return True
        if len(lines) < 2 or lines[0] != HEADER:
            return False
        for line in lines[1:]:
            match = ROW.fullmatch(line)
            if not match or (match[1] == 'Mounted') != (match[3] != '—'):
                return False
        return True
    except (ValueError, RecursionError):
        return False
