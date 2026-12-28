"""Keep only allowlisted error terms and bounded codes from a failed private command."""

import re

TERMS = (
    'Permission denied', 'Operation not permitted', 'Authorization failed', 'Read-only file system',
    'No such file or directory', 'No space left on device', 'Invalid argument', 'Operation not supported',
    'Device busy', 'Device or resource busy', 'Not a directory', 'File exists', 'Input/output error',
    'Device not configured', 'Directory has no recognized encrypted-vault configuration',
    'Failed to start', 'Failed to inspect', 'Failed to create', 'Failed to mount', 'Failed to format',
    'Prepare private runtime', 'Prepare CGD snapshot directory', 'No free NetBSD', 'CGD parameters',
    'cgdconfig', 'vndconfig', 'newfs', 'mount_ffs', 'anylinuxfs', 'macFUSE',
    'cryptsetup', 'losetup', 'mkfs', 'fusermount', 'FUSE permissions', 'access to /dev/fuse',
    'filesystem shutdown', 'LUKS provider', 'LUKS worker', 'failed to bind its private mount',
    'VeraCrypt', 'userspace filesystem', 'cryfs mount failed', 'cryptomator mount failed',
    'gocryptfs mount failed', 'Backend did not confirm a clean close', 'Incomplete initialization retained',
    'mountpoint', 'session registry', 'backing file', 'source identity', 'source file',
    'sudo:', 'doas:', '[sudo]', 'polkit', 'password for', 'a password is required',
    'unable to restore terminal settings', 'Inappropriate ioctl for device',
    'unable to resolve host', 'unable to open', 'unable to execute', 'unable to allocate',
    'not found', 'not installed', 'unavailable', 'timed out', 'already mounted', 'unsupported',
)


# This is the complete public suffix from the confined CryFS supervisor.
# A receipt is untrusted too. Validate the same grammar again before display.
_BYTE = rb'(?:[1-9][0-9]?|1[0-9]{2}|2[0-4][0-9]|25[0-5])'
_CRYFS_DETAILS = re.compile(
    rb'OpenBSD CryFS stage (?:prepare|spawn|confinement|config|basedirs|device|fuse|authorization|fuse-main|unknown)'
    rb', backend (?:exit (?:0|' + _BYTE + rb')|signal (?:[1-9][0-9]?|1[01][0-9]|12[0-7])|unavailable)'
    rb', errno (?:unavailable|' + _BYTE + rb')')
_CRYFS_FAILURE = re.compile(
    rb'cryfs mount failed \(supervisor [^\r\n]{1,80}\)\. (' + _CRYFS_DETAILS.pattern + rb')\.\r?$', re.MULTILINE)


def error_terms(data):
    match = _CRYFS_FAILURE.search(data)
    if match:
        return ['cryfs mount failed', match[1].decode('ascii')]
    lower = data.lower()
    return [term for term in TERMS if term.lower().encode('ascii') in lower][:4]


def valid_terms(items):
    if (isinstance(items, list) and len(items) == 2 and items[0] == 'cryfs mount failed'
            and isinstance(items[1], str) and len(items[1]) <= 100 and items[1].isascii()
            and _CRYFS_DETAILS.fullmatch(items[1].encode('ascii'))):
        return True
    return (isinstance(items, list) and len(items) <= 4
            and items == [term for term in TERMS if term in items])


def exited_during_prompts(result):
    if not (result.get('status') == 'protocol-error' and result.get('protocol_valid') is False
            and result.get('protocol_error') in ('incomplete-prompt-sequence', 'authorization-prompt')
            and result.get('terminal_eof') is True and result.get('retained') is False
            and type(result.get('prompts')) is int
            and type(result.get('exit')) is int and 1 <= result['exit'] <= 255):
        return False
    if result['prompts'] == 0:
        return True
    lease = result.get('lease_retirement')
    if not isinstance(lease, dict) or not isinstance(lease.get('observation'), dict):
        return False
    processes = lease['observation'].get('processes')
    return (result['protocol_error'] == 'incomplete-prompt-sequence'
            and result['prompts'] == 2 and result['exit'] == 1 and result.get('loop_proof_processes') == []
            and lease.get('required') is True and lease.get('complete') is True
            and isinstance(processes, dict) and set(processes) == {'format'}
            and isinstance(processes['format'], dict) and processes['format'].get('original_absent') is True)
