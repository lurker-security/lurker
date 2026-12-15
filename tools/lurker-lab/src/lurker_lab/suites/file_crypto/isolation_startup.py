"""One fixed, credential-free CLI startup in a sealed native runtime root."""

from .isolation_child import confined_child
from .isolation_references import root_references
from .isolation_devfs import expose_private_terminal, retire_file_devfs, retire_private_terminal
from .isolation_root import guard_owner, inspect_prepared, load_json, native_query, root_directory, root_path, root_record, save_record


def startup_query(journal):
    from pathlib import Path
    import platform
    import time

    def query(argv):
        for attempt in range(3):
            number = len(list(journal.glob('native-*')))
            if number >= 4096:
                raise ValueError('isolated startup native observation exceeds its bound')
            result = native_query(journal, 'native-' + str(number), argv, timeout=60, limit=8*1024*1024)
            observation = {'exit': result['exit'], 'stdout': Path(result['stdout']['path']).read_text(),
                           'stderr': Path(result['stderr']['path']).read_text()}
            # FreeBSD can complete fstat with an allocation error and a
            # partial inventory. Keep that probe's journal and
            # retry only its exact observed availability error. The consumer
            # must still validate a complete, diagnostic-free inventory.
            paths = argv[2:] if argv[:2] == ['/usr/bin/fstat', '-m'] else argv[1:]
            header = observation['stdout'].splitlines()[:1]
            retry = (platform.system() == 'FreeBSD' and argv[0] == '/usr/bin/fstat'
                     and paths and all(Path(value).is_absolute() for value in paths)
                     and observation['exit'] == 0
                     and observation['stderr'] == 'fstat: kinfo_getfile(): Cannot allocate memory\n'
                     and header and header[0].split() == ['USER', 'CMD', 'PID', 'FD', 'MOUNT', 'INUM', 'MODE', 'SZ|DV', 'R/W', 'NAME'])
            if not retry or attempt == 2:
                return observation
            time.sleep(0.05)
    return query


def startup_process(query, pid):
    result = query(['/bin/ps', '-p', str(pid), '-o', 'lstart='])
    signature = result['stdout'].strip()
    if result['exit'] != 0 or result['stderr'] or not signature or len(signature) > 128:
        raise ValueError('isolated startup process has no native birth identity')
    return {'pid': pid, 'signature': signature, 'signature_tz': 'UTC'}


def startup_identity(journal, descriptor, pid):
    import os
    import select
    import time

    phases = ['session', 'descriptors', 'root', 'identity', 'terminal', 'cwd']
    buffer, observed, total = bytearray(), [], 0
    beginning = time.monotonic()
    while True:
        remaining = 10 - (time.monotonic() - beginning)
        if remaining <= 0 or not select.select([descriptor], [], [], max(0, remaining))[0]:
            raise ValueError('isolated startup child did not publish its pre-execution identity')
        packet = os.read(descriptor, 4097 - total)
        total += len(packet)
        if not packet or total > 4096:
            raise ValueError('isolated startup child has an incomplete pre-execution identity')
        buffer.extend(packet)
        while b'\n' in buffer:
            line, _, pending = buffer.partition(b'\n')
            buffer = bytearray(pending)
            value = load_json(bytes(line))
            if isinstance(value, dict) and set(value) == {'schema', 'stage'}:
                if type(value['schema']) is not int or value['schema'] != 1 or len(observed) >= len(phases) or value['stage'] != phases[len(observed)]:
                    raise ValueError('isolated startup child transition phase is invalid')
                observed.append(value['stage'])
                save_record(journal / 'preexec-progress.json', {'schema': 1, 'pid': pid, 'phases': observed,
                            'elapsed_ms': int((time.monotonic() - beginning)*1000)})
            else:
                if observed != phases or buffer:
                    raise ValueError('isolated startup child identity lacks its complete ordered transition')
                return value


def admit_confined_child(run, claim, prepared, child, incoming, gate, account, query):
    """Open the execution gate only after all native identity and root checks."""
    import os
    from pathlib import Path
    import platform
    import stat

    root = Path(prepared['root'])
    identity = {name: prepared['tree'][0][name] for name in ('device', 'inode')}
    save_record(run / 'pid.json', {'schema': 1, 'pid': child})
    proof = startup_identity(run, incoming, child)
    if not isinstance(proof, dict) or proof.get('groups') not in ([], [account.pw_gid]):
        raise ValueError('isolated startup child retained supplementary groups')
    expected = {'schema': 1, 'pid': child, 'uid': account.pw_uid, 'gid': account.pw_gid,
                'groups': proof['groups'], 'supplementary_groups': [],
                'root': identity, 'cwd': '/work', 'terminal': True, 'administrator_removed': True,
                'exec_descriptors': [0, 1, 2]}
    if proof != expected:
        raise ValueError('isolated startup child differs from its required pre-execution identity')
    process = startup_process(query, child)
    save_record(run / 'child.json', process)
    paths = [str(root / record['path'].lstrip('/')) for record in prepared['tree'] if not stat.S_ISCHR(record['mode'])]
    references = root_references(root, paths, query, platform.system())
    if child not in references['root_users']['processes']:
        raise ValueError('native process inspection cannot verify the isolated child root')
    save_record(run / 'preexec.json', {'identity': proof, 'process': process, 'references': references})
    guard_owner(claim['lock'])
    save_record(run / 'exec.intent.json', {'schema': 1, 'process': process, 'root': identity})
    if os.write(gate, b'X') != 1:
        raise ValueError('isolated startup execution admission was incomplete')
    return proof, process


def run_startup(journal, claim):
    import errno
    import hashlib
    import os
    from pathlib import Path
    import pwd
    import select
    import time

    prepared = inspect_prepared(journal, claim)
    if (journal / 'retire.intent.json').exists() or (journal / 'retired.json').exists():
        raise ValueError('isolated startup cannot follow retirement')
    if (journal / 'runs').exists():
        result = root_record(journal / 'runs/startup/result.json')
        if result['transaction'] != claim['transaction'] or result['lock'] != claim['lock']:
            raise ValueError('isolated startup result changed its original owner')
        return result
    runs = root_directory(journal / 'runs', 0o700)
    run = root_directory(runs / 'startup', 0o700)
    query = startup_query(run)
    supervisor = startup_process(query, os.getpid())
    account = pwd.getpwuid(claim['lock']['uid'])
    root = Path(prepared['root'])
    identity = {name: prepared['tree'][0][name] for name in ('device', 'inode')}
    argv = [claim['specification']['entry'], '--help']
    environment = {'HOME': '/work/home', 'TMPDIR': '/work/tmp', 'PATH': claim['specification']['search_path'],
                   'LC_ALL': 'C', 'LANG': 'C', 'TZ': 'UTC'}
    save_record(run / 'intent.json', {'schema': 1, 'transaction': claim['transaction'], 'lock': claim['lock'],
                'supervisor': supervisor, 'argv': argv, 'root': identity, 'observation_seconds': 30})
    master = slave = incoming = outgoing = gate_in = gate_out = None
    child = status = None
    terminal_device = None
    transcript, eof, failure = bytearray(), False, None
    def drain(wait):
        nonlocal eof, failure
        if eof:
            time.sleep(wait)
            return
        if not select.select([master], [], [], wait)[0]:
            return
        try:
            block = os.read(master, 65536)
        except OSError as error:
            if error.errno != errno.EIO:
                raise
            block = b''
        if not block:
            eof = True
        available = 1024*1024 - len(transcript)
        transcript.extend(block[:available])
        if len(block) > available:
            failure = failure or 'output-limit'
    try:
        master, slave = os.openpty()
        os.fchown(slave, account.pw_uid, account.pw_gid)
        os.fchmod(slave, 0o600)
        if prepared.get('devfs') is not None:
            terminal_device = expose_private_terminal(journal, root, prepared['devfs'], slave, account.pw_uid, account.pw_gid)
        incoming, outgoing = os.pipe()
        gate_in, gate_out = os.pipe()
        child = os.fork()
        if child == 0:
            try:
                confined_child(str(root), identity, {'uid': account.pw_uid, 'gid': account.pw_gid},
                               argv, environment, slave, outgoing, gate_in)
            except BaseException:
                try:
                    os.write(2, b'isolated startup child could not execute\n')
                finally:
                    os._exit(125)
        os.close(slave)
        slave = None
        os.close(outgoing)
        outgoing = None
        os.close(gate_in)
        gate_in = None
        proof, process = admit_confined_child(run, claim, prepared, child, incoming, gate_out, account, query)
        os.close(gate_out)
        gate_out = None
        deadline = time.monotonic() + 30
        while status is None:
            drain(0.05)
            found, observed = os.waitpid(child, os.WNOHANG)
            if found:
                status = observed
            elif time.monotonic() >= deadline and failure != 'deadline':
                failure = 'deadline'
                save_record(run / 'retained.json', {'schema': 1, 'process': process, 'supervisor': supervisor,
                                                    'reason': failure, 'terminal_retained': True})
        while not eof and select.select([master], [], [], 0)[0]:
            drain(0)
        with (run / 'terminal.bin').open('xb') as output:
            output.write(transcript)
            output.flush()
            os.fsync(output.fileno())
        result = {'schema': 1, 'state': 'startup-terminal', 'transaction': claim['transaction'], 'lock': claim['lock'],
                  'supervisor': supervisor, 'process': process, 'preexec': proof, 'exit': os.waitstatus_to_exitcode(status),
                  'observation_error': failure, 'captured_bytes': len(transcript),
                  'output_sha256': hashlib.sha256(transcript).hexdigest()}
        save_record(run / 'result.json', result)
        return result
    finally:
        # EOF refuses exec if admission failed. Never signal the child or close
        # its controlling terminal while it is live, even after a deadline.
        if gate_out is not None:
            os.close(gate_out)
            gate_out = None
        if child is not None and child > 0:
            while status is None:
                try:
                    drain(0.1)
                except OSError:
                    time.sleep(0.1)
                found, observed = os.waitpid(child, os.WNOHANG)
                if found:
                    status = observed
            save_record(run / 'child-terminal.json', {'schema': 1, 'pid': child,
                        'exit': os.waitstatus_to_exitcode(status), 'supervisor': supervisor})
        if terminal_device is not None:
            retire_private_terminal(journal, root, prepared['devfs'], terminal_device)
        for descriptor in (master, slave, incoming, outgoing, gate_in, gate_out):
            if descriptor is not None:
                os.close(descriptor)


def retire_startup_root(journal, claim):
    import os
    import platform
    import shutil
    import stat

    if (journal / 'retired.json').exists():
        if os.path.lexists(journal / 'root'):
            raise ValueError('retired isolated startup root was recreated')
        return root_record(journal / 'retired.json')
    if (journal / 'retire.intent.json').exists():
        raise ValueError('isolated startup retirement is uncertain')
    prepared = inspect_prepared(journal, claim)
    run = root_path(journal / 'runs/startup', True)
    intent = root_record(run / 'intent.json')
    process = root_record(run / 'child-terminal.json')
    pid = root_record(run / 'pid.json')
    if (intent['transaction'] != claim['transaction'] or intent['lock'] != claim['lock']
            or process['supervisor'] != intent['supervisor'] or process['pid'] != pid['pid']):
        raise ValueError('isolated startup terminal proof changed its original process or owner')
    query = startup_query(run)
    supervisor = intent['supervisor']
    observed = query(['/bin/ps', '-p', str(supervisor['pid']), '-o', 'lstart='])
    signature = observed['stdout'].strip()
    absent = observed == {'exit': 1, 'stdout': '', 'stderr': ''}
    replaced = observed['exit'] == 0 and signature and signature != supervisor['signature'] and not observed['stderr']
    if not (absent or replaced):
        raise ValueError('isolated startup original supervisor is live or uncertain')
    root = root_path(journal / 'root', True)
    references = root_references(root, [str(root / record['path'].lstrip('/')) for record in prepared['tree']
                                       if not stat.S_ISCHR(record['mode'])],
                                 query, platform.system())
    if references['processes']:
        raise ValueError('isolated startup root still has native process references')
    # This operation accepts only the unchanged startup tree, including its
    # originally sealed devices. Payload changes need their own lifecycle.
    inspect_prepared(journal, claim)
    if not shutil.rmtree.avoids_symlink_attacks:
        raise ValueError('native startup retirement requires descriptor-based removal')
    save_record(journal / 'retire.intent.json', {'schema': 1, 'transaction': claim['transaction'],
                'root': references['root'], 'references': references, 'supervisor_state': 'absent' if absent else 'replaced'})
    if prepared.get('devfs') is not None:
        retire_file_devfs(journal, root, prepared['devfs'])
    shutil.rmtree(root)
    if os.path.lexists(root):
        raise ValueError('isolated startup root retirement did not finish')
    result = {'schema': 1, 'state': 'retired-startup', 'transaction': claim['transaction'], 'lock': claim['lock'],
              'root_absent': True, 'execution_started': (run / 'exec.intent.json').exists(), 'references': references}
    save_record(journal / 'retired.json', result)
    return result
