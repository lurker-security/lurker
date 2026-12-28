"""Compare bounded Arch mtree records with the actual archive members."""

import gzip
import io
import re

from lurker_build.common.validation import evidence_path


def mtree_word(value):
    encoded = value.encode('utf-8', errors='strict')
    if re.search(rb'\\(?![0-7]{3})', encoded):
        raise ValueError('Arch mtree word has an ambiguous escape')
    decoded = re.sub(rb'\\([0-7]{3})', lambda match: bytes([int(match[1], 8)]), encoded).decode('utf-8', errors='strict')
    if not decoded or any(ord(char) < 32 for char in decoded) or '\\' in decoded:
        raise ValueError('Arch mtree word is empty or contains a control character')
    return decoded


def inspect_mtree(data, expected):
    if not isinstance(data, bytes) or not 0 < len(data) <= 1024**2 or not isinstance(expected, dict) or not expected:
        raise ValueError('Arch mtree requires bounded compressed bytes and a nonempty member inventory')
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as source:
        expanded = source.read(64 * 1024**2 + 1)
    if len(expanded) > 64 * 1024**2 or b'\0' in expanded or b'\r' in expanded:
        raise ValueError('Arch mtree is oversized or has an ambiguous separator')
    defaults, observed = {}, {}
    permitted = {'type', 'uid', 'gid', 'mode', 'time', 'size', 'sha256digest', 'link'}
    for line in expanded.decode('utf-8', errors='strict').split('\n'):
        if not line.strip() or line.startswith('#'):
            continue
        words = line.split()
        attributes = {}
        for word in words[1:]:
            if '=' not in word:
                raise ValueError('Arch mtree contains a keyword without a value')
            key, value = word.split('=', 1)
            if key not in permitted or key in attributes or not value:
                raise ValueError('Arch mtree contains an unknown, empty or duplicated keyword')
            attributes[key] = value
        if words[0] == '/set':
            if not attributes or not set(attributes) <= {'type', 'uid', 'gid', 'mode'}:
                raise ValueError('Arch mtree has unsafe inherited attributes')
            defaults.update(attributes)
            continue
        if not words[0].startswith('./'):
            raise ValueError('Arch mtree path is outside its package root')
        name = evidence_path(mtree_word(words[0][2:]))
        if name not in expected or name in observed or len(observed) >= 250000:
            raise ValueError('Arch mtree path is unexpected, repeated or oversized')
        fields = defaults | attributes
        if (fields.get('uid') != '0' or fields.get('gid') != '0' or fields.get('type') not in {'file', 'dir', 'link'}
                or re.fullmatch('[0-7]{3,4}', fields.get('mode', '')) is None
                or re.fullmatch(r'[0-9]{1,20}(?:\.[0-9]{1,9})?', fields.get('time', '')) is None):
            raise ValueError('Arch mtree has unsafe ownership, mode, type or time metadata')
        record = {'kind': fields['type'], 'mode': int(fields['mode'], 8)}
        if fields['type'] == 'file':
            if (re.fullmatch('[0-9]{1,20}', fields.get('size', '')) is None
                    or re.fullmatch('[a-f0-9]{64}', fields.get('sha256digest', '')) is None or 'link' in fields):
                raise ValueError('Arch mtree regular file has invalid size or digest fields')
            record.update(bytes=int(fields['size']), sha256=fields['sha256digest'])
        elif fields['type'] == 'link':
            if not isinstance(fields.get('link'), str) or any(key in fields for key in ('size', 'sha256digest')):
                raise ValueError('Arch mtree link has inconsistent attributes')
            record['target'] = mtree_word(fields['link'])
        elif any(key in fields for key in ('size', 'sha256digest', 'link')):
            raise ValueError('Arch mtree directory has file attributes')
        if record != expected[name]:
            raise ValueError('Arch mtree record differs from its actual archive member')
        observed[name] = record
    if observed != expected:
        raise ValueError('Arch mtree omits archive members')
    return {'valid': True, 'members': len(observed)}
