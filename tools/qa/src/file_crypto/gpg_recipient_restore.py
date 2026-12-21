"""Restore one isolated recipient through the CLI and native GnuPG."""

from .age_passphrase import terminal_check
from .age_recipients import reference
from .gpg_passphrase import check_gpg_reference, restored_file


def restore_recipient(case, inputs, binary, recipients, person, prefix, cipher, payload, expected, data):
    environment = recipients.realms[person].environment
    destination, upstream = [payload / (prefix + suffix) for suffix in ('-restored.pdf', '-reference.pdf')]
    result = case.private_operation(prefix + '-decrypt', [binary, 'decrypt', '--method', 'gnupg',
                                    str(cipher), str(destination)], case.work, environment, inputs)
    terminal_check(case, prefix + '-decrypt-terminal-protocol', result)
    case.check(prefix + '-decrypt-exit', result['exit'])
    restored_file(case, prefix + '-restored-file', destination, expected, data,
                  prefix + '-restored-byte-match', prefix + '-restored-private')
    result = reference(case, inputs, environment, prefix + '-reference', [*recipients.native(person),
                       '--pinentry-mode', 'cancel', '--status-fd', '1', '--output', str(upstream), '--decrypt', str(cipher)])
    check_gpg_reference(case, prefix, result, upstream, expected, data)
