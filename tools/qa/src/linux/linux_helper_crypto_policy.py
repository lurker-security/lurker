"""Read the fixed helper-create crypto options without publishing native arguments."""


def cryptsetup_helper_create_policy(arguments,stage,phase):
    import os
    from pathlib import Path
    import re
    if (not isinstance(arguments,list) or not 1<=len(arguments)<=128
            or any(type(value) is not bytes or b'\0' in value for value in arguments)
            or sum(len(value)+1 for value in arguments)>16384 or phase not in {'format','initialize'}
            or not isinstance(stage,str) or not Path(stage).is_absolute() or str(Path(stage))!=stage
            or '..' in Path(stage).parts or len(os.fsencode(stage))>4096 or any(ord(char)<32 for char in stage)):
        raise ValueError('helper create policy requires bounded native options and one declared staged source')
    if arguments[0] not in (b'cryptsetup',b'/usr/sbin/cryptsetup',b'/usr/bin/cryptsetup',b'/sbin/cryptsetup',b'/bin/cryptsetup'):
        raise ValueError('helper create policy has a different native tool invocation')
    aliases={b'--type':'type',b'-c':'cipher',b'--cipher':'cipher',b'-s':'key_bits',b'--key-size':'key_bits',
             b'--pbkdf':'kdf',b'--pbkdf-memory':'memory',b'-i':'time',b'--iter-time':'time',b'--key-file':'key_file',b'-d':'key_file',
             b'--keyfile-size':'key_bytes'}
    switches={b'-v',b'--use-urandom',b'--batch-mode',b'--disable-external-tokens'}
    values={};selected=set();positional=[];index=1
    while index<len(arguments):
        token=arguments[index]
        if token in aliases:
            name=aliases[token]
            if name in values or index+1>=len(arguments):raise ValueError('helper crypto options repeat or omit a value')
            values[name]=arguments[index+1];index+=2
        elif token in switches:
            if token in selected:raise ValueError('helper crypto options repeat a switch')
            selected.add(token);index+=1
        else:positional.append(token);index+=1
    # The case sends a 32-byte token in unpadded URL-safe base64.
    credential = {'key_file': b'-', 'key_bytes': b'43'}
    if phase=='format':
        if (values!={**credential,'type':b'luks2','cipher':b'aes-xts-plain64','key_bits':b'512','kdf':b'argon2id','memory':b'1048576','time':b'5000'}
                or selected!={b'-v',b'--use-urandom',b'--batch-mode'}
                or positional!=[b'luksFormat',os.fsencode(stage)]):
            raise ValueError('helper format options differ from the fixed AES profile and stdin credential option')
        return {'policy':'linux-default-aes-helper-create-v2','phase':'format','type':'luks2','cipher':'aes-xts-plain64',
                'key_bits':512,'kdf':'argon2id','memory_limit_kib':1048576,'calibration_target_ms':5000,
                'random_source_option':'urandom','interactive_verification':False,'credential_transport':'stdin-option'}
    if (values!={**credential,'type':b'luks2'} or selected!={b'--disable-external-tokens'} or len(positional)!=3
            or positional[:2]!=[b'open',os.fsencode(stage)] or re.fullmatch(rb'lurker_[A-Za-z0-9_-]{1,120}',positional[2]) is None):
        raise ValueError('helper initialization options differ from the fixed writable open and stdin credential option')
    return {'policy':'linux-default-aes-helper-create-v2','phase':'initialize','type':'luks2','readonly':False,
            'credential_transport':'stdin-option','mapper_name_valid':True}
