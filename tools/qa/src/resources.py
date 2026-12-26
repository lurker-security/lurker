"""Grants and release checks owned by one host executor."""

from functools import cache
import hashlib
import os
from pathlib import Path
import stat
from types import SimpleNamespace

from lurker_lab.common.commands import utc_now, utc_text
from lurker_lab.common.mount_paths import mount_root_metadata
from lurker_lab.common.records import atomic_json, bounded_regular_file, json_bytes, load_json
from lurker_lab.common.transport.jobs import birth_signature
from .interfaces.private_cleanup import TREES, cleanup_private_trees, record_release


def resource_conflict(recipe, state, isolated):
    """A verified storage hold permits only independent, private file operations."""
    retained, pending = state['retained'], state['pending_cleanup']
    if recipe['phase'] == 'finalize' or not (retained or pending):
        return None
    if not isolated or pending != list(isolated) or retained != list(isolated.values()):
        return {'capability': 'exclusive-native-resources', 'retained': len(retained)}
    if (recipe['cleanup'] == 'private-files-removed'
            and recipe['operation'] in {'age-passphrase', 'age-recipients', 'gpg-passphrase', 'gpg-recipients',
                                        'gpg-mixed', 'cms-shared', 'cms-recipients', 'cms-mixed',
                                        'file-output', 'file-truncated', 'cli-contract', 'credential-smoke'}):
        return None
    return {'capability': 'protected-storage', 'cases': pending}


def directory_id(path):
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) != 0o700):
        raise ValueError('Unsafe case directory')
    return {'device': info.st_dev, 'inode': info.st_ino, 'uid': info.st_uid}


def completed_workload(entry, result):
    """A mounted file workload records its actions inside the command that ran it."""
    intent = load_json(bounded_regular_file(entry / 'intent.json', 1024 * 1024))
    claim = bounded_regular_file(entry / 'claim.json', 1024 * 1024)
    if ('argv' in intent or not {'phase', 'mount', 'pid', 'actions'} <= intent.keys()
            or result['claim_sha256'] != hashlib.sha256(claim).hexdigest()):
        return False
    recorded = load_json(claim)
    return (all(recorded.get(key) == value for key, value in intent.items())
            and result['phase'] == intent['phase'] and result['mount'] == intent['mount'])


def commands_closed(work, supervisors=()):
    """Every launch must have a final observation. Do not follow private trees."""
    for entry in work.iterdir():
        if entry.name in TREES or entry in supervisors or not stat.S_ISDIR(entry.lstat().st_mode):
            continue
        try:
            (entry / 'intent.json').lstat()
        except FileNotFoundError:
            continue
        try:
            result = load_json(bounded_regular_file(entry / 'result.json', 4 * 1024 * 1024))
            if not isinstance(result, dict):
                return False
            if result.get('status') in {'PASS', 'FAIL'} and 'claim_sha256' in result:
                if not completed_workload(entry, result):
                    return False
                continue
        except (FileNotFoundError, ValueError, TypeError, KeyError):
            return False
        stopped = (result.get('status') == 'timeout' and 'exit' in result and result['exit'] is None
                   and result.get('log') == str(entry / 'observed.log'))
        if result.get('retained') is not False or not (type(result.get('exit')) is int or stopped):
            return False
    return True


def retained_grant(job, host, plan_sha256, key, recipe_sha256, sha256, *, after_boot=False,
                   verify_exit=None, abandoned=None):
    """Match the private case to the grant digest in the published evidence."""
    from lurker_lab.common.records import bounded_regular_file, load_json
    from lurker_lab.suites.macos.macos_guard import case_directory

    work = case_directory(job) / 'cases' / hashlib.sha256(key.encode()).hexdigest()
    if os.getuid() != os.geteuid() or not os.getuid() or work.resolve(strict=True) != work:
        raise ValueError('Recovery requires the original private case directory')
    data = bounded_regular_file(work / 'resources.json', 65536)
    if hashlib.sha256(data).hexdigest() != sha256:
        raise ValueError('The original grant changed')
    record = load_json(data)
    claim = load_json(bounded_regular_file(work / 'claim.json', 65536))
    identity = dict(key=key, plan_sha256=plan_sha256, recipe_sha256=recipe_sha256, started=claim['started'])
    expected = dict(identity, schema=1, host=host, work=directory_id(work), cleanup=record['owner']['cleanup'])
    if abandoned is not None:
        stopped_executor(record, *abandoned)
        if (record['phase'] not in {'active', 'releasing', 'retained'}
                or expected['cleanup'] != 'private-files-removed'
                or set(record) - {'owner', 'phase', 'files', 'trees', 'pending', 'round', 'deadline', 'updated',
                                  'boot_id', 'executor_pid', 'executor_started'}):
            raise ValueError('The stopped case requires its native release procedure')
    elif not after_boot and record['phase'] != 'retained':
        raise ValueError('The case has no retained grant')
    if (record['owner'] != expected or claim != identity
            or record['pending'] or not set(record['trees']) <= set(TREES)):
        raise ValueError('Case identity or grant is incomplete')
    verified = ()
    if verify_exit is not None:
        if after_boot:
            raise ValueError('A late process check requires the original boot')
        terminal = verify_exit(work)
        if terminal.parent != work or terminal.name in TREES:
            raise ValueError('The stopped command is outside its grant')
        directory_id(terminal)
        verified = (terminal,)
    if not after_boot and not commands_closed(work, verified):
        raise ValueError('The stopped case has an unresolved command')
    return work, record


def release_recorded_trees(*, sha256, after_boot=False, **grant):
    """Release private files only after the native adapter verifies the stopped case."""
    work, record = retained_grant(**grant, sha256=sha256, after_boot=after_boot)
    mount = record.get('bsd_mount')
    if mount and (mount.get('released') is not True or os.path.lexists(mount['path'])):
        raise ValueError('The BSD mount directory has no verified release')
    # The short GnuPG home and its agent sockets live outside the case trees.
    recipients = record.get('recipients')
    if recipients is not None or os.path.lexists(work / 'gpg-recipient-fixture.json'):
        if not recipients or recipients.get('released') is not True or os.path.lexists(recipients['path']):
            raise ValueError('The recipient agents and their private home have no verified release')
    marker = work / 'resources-released.json'
    proof = {'sha256': sha256, 'released': True}
    if os.path.lexists(marker):
        if (load_json(bounded_regular_file(marker, 1024)) != proof
                or any(os.path.lexists(work / name) for name in record['trees'])):
            raise ValueError('The released case changed')
        return proof
    if 'home_mount' in record:
        from lurker_lab.suites.linux.fuse_mounts import release_parent
        release_parent(work, record)
    if record['trees']:
        case = SimpleNamespace(work=work, retained=[])
        if not cleanup_private_trees(case, tuple(record['trees']), expected=record['trees'])['clean']:
            raise ValueError('The private grant is still in use or changed')
    atomic_json(marker, proof)
    return proof


@cache
def executor_started(pid):
    """Read the executor start time once per worker, including a reboot continuation."""
    return birth_signature(pid, 'UTC')


def stopped_executor(record, plan, boot):
    """Check a grant while holding the original worker lock. Age alone cannot permit release."""
    from .schema import timestamp

    pid, started = record['executor_pid'], record['executor_started']
    if (record['round'] != plan['round'] or record['deadline'] != plan['deadline']
            or not record['boot_id'] or not boot or type(pid) is not int or pid <= 0 or not started
            or timestamp(record['updated']) < timestamp(record['owner']['started'])):
        raise ValueError('The executor identity or grant times are incomplete')
    if record['phase'] == 'reboot':
        raise ValueError('The case has a planned reboot checkpoint')
    if record['boot_id'] != boot:
        return 'boot-changed'
    expired = utc_now() >= timestamp(record['deadline'])
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return 'expired' if expired else 'stopped'
    observed = birth_signature(pid, 'UTC')
    if not observed or observed == started:
        raise ValueError('The executor is still present or its identity is uncertain')
    return 'pid-reused'


class CaseResources:
    def __init__(self, case, context):
        self.case = case
        self.inputs = context.get('inputs') if context else None
        self.cli = (context or {}).get('state', {}).get('installed', {}).get('path')
        self.recipients = self.isolation = None
        self.closed_supervisors = set()
        self.directory = None
        self.storage = self.vault = None
        self.isolated = False
        self.granted_inventory = None
        self.path = case.work / 'resources.json'
        self.binding = dict(schema=1, host=case.planned['host'], key=case.planned['key'],
                            plan_sha256=case.plan_sha256, recipe_sha256=case.planned['recipe_sha256'],
                            work=directory_id(case.work), started=case.started, cleanup=case.recipe.get('cleanup', 'none'))
        self.record = dict(owner=self.binding, trees={}, pending=[], phase='granted')
        if case.resuming:
            data = bounded_regular_file(self.path, 65536)
            if hashlib.sha256(data).hexdigest() != case.resources_sha256:
                raise ValueError('The checkpoint resource record changed')
            self.record = load_json(data)
            if self.record['owner'] != self.binding or self.record['phase'] != 'reboot':
                raise ValueError('Reboot grant differs from the original case')
        elif os.path.lexists(self.path):
            raise ValueError('Case resources already have a grant')
        identity = (context or {}).get('identity')
        self.record.update(round=case.plan['round'], deadline=case.plan['deadline'],
                           boot_id=getattr(identity, 'boot', None), executor_pid=os.getpid(),
                           executor_started=executor_started(os.getpid()))
        self.save('active')

    def save(self, phase):
        if directory_id(self.case.work) != self.binding['work']:
            raise ValueError('The case directory changed')
        self.record.update(phase=phase, updated=utc_text(utc_now()))
        atomic_json(self.path, self.record)

    def assign_session(self, source, point, method=None):
        """Grant each source and mount point once, including control volumes."""
        from .storage.storage_inventory import source_tracking

        method = method or self.binding['key'].split('/')[2]
        sessions = self.record.setdefault('sessions', [])
        for session in sessions:
            if (session['source'], session['mountpoint'], session['method']) == (str(source), str(point), method):
                return session
        session = dict(source=str(source), mountpoint=str(point), method=method,
                       status='assigned', before=source_tracking(source)['state'])
        sessions.append(session)
        return session

    def observe_session(self, status, mount=None, *, session=None):
        """The optional login record identifies a selection. Native checks authorize close."""
        from .storage.storage_inventory import source_tracking

        if session is None:
            session, = self.record['sessions']
        session['status'] = status
        if status == 'open':
            session['tracking'] = source_tracking(session['source'])
            if mount is not None:
                session['mount_id'] = mount.get('mount_id', mount.get('id'))

    def storage_session(self, fixture):
        claim, state = fixture.claim, fixture.state
        session = self.assign_session(claim['image'], claim['mountpoint'])
        if state['status'] == 'open':
            self.observe_session('open', state['current_chain']['mount'], session=session)
        elif state['status'] in ('closed', 'retired'):
            self.observe_session('closed', session=session)

    def helper_sessions(self):
        """Record paths for native helpers that run several CLI calls in one command."""
        operation = self.case.recipe['operation']
        if operation in {'linux-keyslot-payload', 'linux-cross-mode', 'linux-tagged-mount'}:
            from .linux.linux_cross_mode_control import control_sessions
            pairs = control_sessions(self.case.work, operation)
        elif (operation in {'freebsd-guardian-file', 'freebsd-guardian-storage'}
              and self.binding['key'].split('/')[5] == 'file'):
            from .freebsd.freebsd_guardian_file import guardian_session
            pairs = [guardian_session(self.case, operation)]
        else:
            return
        for source, point in pairs:
            self.assign_session(source, point)
        self.save('active')

    def session_command(self, argv):
        """Record CLI intent when the platform adapter keeps its handles in the executor."""
        if argv[1:3] == ['-n', '--']:
            argv = argv[3:]
        if not self.cli or len(argv) < 3 or argv[0] != self.cli or '--no-mount' in argv:
            return None
        sessions = self.record.get('sessions', [])
        if argv[1] in ('close', 'unmount'):
            matches = [s for s in sessions if argv[-1] in (s['source'], s['mountpoint'])]
            if len(matches) == 1:
                return 'closed', matches[0]
        elif argv[1] in ('open', 'mount') and len(argv) >= 4:
            source, point = argv[-2:]
            if not sessions:
                if not (Path(source).is_relative_to(self.case.work) and '..' not in Path(source).parts
                        and '..' not in Path(point).parts and (Path(point).is_relative_to(self.case.work)
                        or point == self.record.get('bsd_mount', {}).get('path'))):
                    return None
                session = self.assign_session(source, point)
                self.save('active')
                return 'open', session
            for session in sessions:
                if (source, point) == (session['source'], session['mountpoint']):
                    return 'open', session
        return None

    def grant(self, names):
        if (not names or len(names) != len(set(names)) or set(names) - set(TREES)
                or self.record['pending'] or set(names) & self.record['trees'].keys()):
            raise ValueError('Unexpected case directory grant')
        self.record['pending'] = list(names)
        self.save('preparing')
        for name in names:
            path = self.case.work / name
            path.mkdir(mode=0o700)
            self.record['trees'][name] = directory_id(path)
            self.record['pending'].remove(name)
        self.save('active')

    def home_mount(self):
        from .linux.fuse_mounts import assigned_parent, grant_parent

        if not self.case.resuming:
            self.save('preparing')
            self.record['home_mount'] = grant_parent(self.case.work)
            self.save('active')
        elif 'home_mount' not in self.record:
            raise ValueError('The original FUSE grant is missing')
        self.case.fuse_parent = assigned_parent(self.case.work, self.record)

    def adopt_payload(self):
        """Record a payload after the native adapter verifies its owner."""
        if 'payload' in self.record['trees'] or self.record['pending']:
            raise ValueError('Unexpected native payload')
        self.record['trees']['payload'] = directory_id(self.case.work / 'payload')
        self.save('active')

    def private_files(self, label):
        if (self.binding['cleanup'] != 'private-files-removed' or 'files' in self.record
                or label not in {'private-file-cleanup', 'cli-cleanup', 'credential-cleanup', 'keyslot-control-cleanup'}):
            raise ValueError('The case does not have a private file grant')
        self.record['files'] = label
        self.grant(['payload'])

    def commands_closed(self):
        scopes = self.recipients.scopes.values() if self.recipients else ()
        return commands_closed(self.case.work, self.closed_supervisors | {scope.root for scope in scopes})

    def run_granted(self, grant, actions):
        """Run actions only after recording the original fixture identity."""
        self.record['fixture'] = grant
        self.save('active')
        try:
            self.run_actions(actions)
        finally:
            self.begin_release()

    def run_isolated(self, transaction, specification, actions):
        self.isolation = transaction
        self.record['isolation'] = {'transaction': transaction.transaction, 'path': transaction.resource['path']}
        self.save('preparing')
        try:
            _, prepared, valid = transaction.prepare(specification)
            self.save('active')
            self.run_actions(lambda child: actions(child, prepared, valid))
        finally:
            self.begin_release()

    def isolated_commands(self):
        if self.isolation is None or self.record['phase'] != 'active':
            raise ValueError('Missing isolated file root')
        _, result, valid = self.isolation.execute()
        return result, valid, self.case.retained

    def begin_release(self):
        ready = False
        try:
            self.save('releasing')
            if self.vault:
                grant = self.record['vault']
                if (directory_id(Path(grant['mountpoint']).parent) != grant['parent']
                        or directory_id(self.vault.source.parent) != grant['source_parent']):
                    return
            ready = self.commands_closed()
        finally:
            if not ready and not self.case.retained:
                self.case.retained.append({'kind': 'case-work', 'operation': str(self.case.work), 'reason': 'protocol'})

    def bsd_mount(self, action):
        """Keep one short native mount path across the case and any assigned reboot."""
        from tempfile import mkdtemp
        from lurker_lab.common.scratch import qa_workspace
        from .openbsd.openbsd_mount import create_openbsd_reboot_mountpoint

        host, code, method = self.binding['key'].split('/')[:3]
        if (host not in {'freebsd', 'openbsd', 'dragonflybsd'} or method != 'veracrypt'
                or self.case.retained or not self.commands_closed()):
            raise ValueError('A quiet BSD file vault grant is required')
        saved = self.record.get('bsd_mount')
        if action == 'grant' and saved is None:
            if host == 'openbsd' and code == 'V10':
                point = create_openbsd_reboot_mountpoint(os.getuid())
            else:
                parent = Path(mkdtemp(prefix='lurker-' + code.lower() + '-', dir=qa_workspace()))
                point = parent / 'mnt'
                try:
                    point.mkdir(mode=0o700)
                except OSError:
                    parent.rmdir()
                    raise
            grant = dict(path=str(point), parent=directory_id(point.parent), leaf=mount_root_metadata(point.lstat()))
            self.record['bsd_mount'] = grant
            self.save('active')
            return grant
        if action != 'release' or not saved or saved.get('released'):
            raise ValueError('Unexpected BSD mount request')
        point = Path(saved['path'])
        if (directory_id(point.parent) != saved['parent'] or mount_root_metadata(point.lstat()) != saved['leaf']
                or list(point.parent.iterdir()) != [point]):
            raise ValueError('The private mount directory changed')
        point.rmdir()
        point.parent.rmdir()
        saved['released'] = True
        self.save('releasing')

    def run_vault(self, vault):
        self.vault = vault
        point = Path(vault.mountpoint)
        if 'payload' not in self.record['trees']:
            self.grant(['payload'])
        if os.path.lexists(vault.source):
            raise ValueError('The private vault file already exists')
        self.record['vault'] = {'source': str(vault.source), 'mountpoint': str(point),
                                'source_parent': directory_id(vault.source.parent), 'parent': directory_id(point.parent),
                                'underlay': mount_root_metadata(point.lstat())}
        self.assign_session(vault.source, point)
        self.save('active')
        try:
            self.run_actions(vault.actions)
        finally:
            self.begin_release()

    def vault_action(self, action, label=None, cleanup=False, alias=False):
        vault = self.vault
        if not vault or self.case.retained:
            raise ValueError('Missing private vault grant')
        grant = self.record['vault']
        try:
            if action == 'bind' and vault.original is None:
                value = vault.original = grant['image'] = vault.source_record()
            elif action == 'mount' and vault.original:
                link = vault.source.with_name('duplicate-source') if alias else None
                value = vault.read_mount(label, cleanup=cleanup, alias=link)
                if vault.volume is not None and value != vault.volume:
                    raise ValueError('The original vault mount changed')
                vault.volume = grant['mount'] = value
                self.observe_session('open', value)
            elif action == 'released' and vault.original:
                value = vault.read_release(label, cleanup=cleanup)
                if value:
                    point = Path(vault.mountpoint)
                    value = mount_root_metadata(point.lstat()) == grant['underlay']
                    if value:
                        vault.volume = grant['mount'] = None
                        self.observe_session('closed')
            else:
                raise ValueError('Unexpected private vault observation')
            grant['session'] = vault.session
            self.save('active')
            return {'value': value, 'session': vault.session, 'retained': self.case.retained}
        except (OSError, ValueError, TypeError, KeyError) as error:
            return {'error': type(error).__name__, 'retained': self.case.retained}

    def run_storage(self, fixture, frontend, actions):
        self.storage = fixture
        self.record['storage'] = {'transaction': fixture.transaction, 'inventory': 'storage-before'}
        self.save('preparing')

        def product(child):
            fixture.case, fixture.dispatch = child, child.request
            if frontend is not None:
                frontend.case = child
            actions(child)

        try:
            self.run_actions(product)
        finally:
            self.begin_release()

    def storage_action(self, action):
        from .storage.storage_fixture_case import STORAGE_OBSERVATIONS, StorageFixtureFailure

        fixture = self.storage
        if fixture is None or self.record['phase'] not in {'active', 'preparing'}:
            raise ValueError('Missing storage grant')
        if action == 'uncertain':
            fixture.uncertain = True
            return
        mount = action == 'mount-fsid'
        if mount:
            if (not fixture.state or fixture.state['status'] != 'open' or fixture.uncertain
                    or fixture.identity.system not in {'OpenBSD', 'DragonFly'}):
                raise ValueError('A native FSID requires the original open mount')
        elif action not in STORAGE_OBSERVATIONS:
            raise ValueError('Unauthorized storage request')
        grant = self.record['storage']
        grant.update(action=action, sequence=fixture.sequence if mount else fixture.sequence + 1, observed=False)
        self.save('preparing')
        try:
            value = fixture.observe_mount_as_administrator(fixture.claim['mountpoint']) if mount else fixture.call(action)
            reply = {'value': value}
            grant.update(observed=True, status=fixture.state['status'], next_phase=fixture.state['next_phase'])
        except StorageFixtureFailure as error:
            reply = {'error': error.result}
        self.save('active')
        return dict(reply, sequence=fixture.sequence, uncertain=fixture.uncertain,
                    cleanup=self.case.cleanup, retained=self.case.retained)

    def run_directory(self, fixture):
        """Prepare and retire the backing here, even if the product case dies."""
        case = self.case
        before = fixture.inventory('preferences-storage-before')
        if before.get('valid') is not True:
            case.block('setup', {'capability': 'native-storage-inventory'})
        case.check('native-inventory-readable', True)
        self.directory = fixture
        grant = self.record['directory'] = {
            'transaction': fixture.transaction, 'filesystem': fixture.filesystem, 'backend': fixture.backend,
            'mountpoint': str(fixture.point), 'inventory': 'preferences-storage-before',
        }
        self.save('preparing')

        def product(child):
            fixture.dispatch = child.request
            fixture.actions(child)

        try:
            fixture.prepare_backing()
            fixture.vault = Path(fixture.backing['directory']['path']) / 'vault'
            grant['backing'] = fixture.backing['directory']
            fixture.prepare_mountpoint()
            fixture.underlay = grant['underlay'] = mount_root_metadata(fixture.point.lstat())
            self.granted_inventory = fixture.inventory('preferences-storage-granted')
            self.assign_session(fixture.vault, fixture.point, fixture.backend)
            self.save('active')
            self.run_actions(product)
        finally:
            if case.cleanup != 'not-needed':
                self.begin_release()
                retired, stable = self.finish_directory(fixture, before)
        self.check_directory_release(fixture, retired, stable)

    def finish_directory(self, fixture, before):
        """Keep the product outcome and the release result separate."""
        case = self.case
        retired, stable = fixture.cleanup(before)
        clean = retired and stable and self.release_trees(fixture.private_trees)['clean']
        if not clean:
            if not retired and self.directory is fixture:
                self.check_isolation()
            case.retained.append({'kind': f'{fixture.identity.host_id}-preferences-backing',
                                  'transaction': fixture.transaction, 'reason': 'protocol'})
        case.cleanup = 'clean' if clean else 'retained'
        return retired, stable

    def check_directory_release(self, fixture, retired, stable):
        self.case.check(f'plain-{fixture.filesystem}-retired', retired)
        self.case.check('native-inventory-restored', stable)
        self.case.check('cleanup-complete', self.case.cleanup == 'clean')

    def directory_source(self):
        fixture = self.directory
        if fixture is None or fixture.cipher is not None:
            raise ValueError('Unexpected directory source')
        fixture.cipher = mount_root_metadata(fixture.vault.lstat())
        self.record['directory']['cipher'] = fixture.cipher
        self.save('active')
        return fixture.cipher

    def directory_mount(self, mount):
        fixture = self.directory
        grant = self.record['directory']
        if (fixture.cipher is None or mount['mountpoint'] != str(fixture.point)
                or 'interruption' in grant and not grant['interruption']['released']):
            raise ValueError('The mount does not belong to the directory grant')
        fixture.original_mount = grant['mount'] = mount
        self.observe_session('open', mount)
        first = self.case.recipe.get('id') == 'R03' and 'interruption' not in grant
        try:
            if first:
                binding = fixture.session_binding()
                grant['processes'] = [binding[role]['pid'] for role in ('worker', 'monitor')]
                grant['interruption'] = {'binding': binding, 'released': False}
            else:
                grant['processes'] = fixture.directory_processes()
                if not grant['processes'] and fixture.backend != 'pefs':
                    raise ValueError('Missing directory worker and monitor')
        except (KeyError, OSError, TypeError, ValueError):
            grant['processes'] = None
            raise
        finally:
            fixture.processes = grant['processes']
            self.save('active')

    def interrupt_directory(self):
        """Stop only the worker bound to the first R03 mount."""
        fixture = self.directory
        grant = self.record['directory']
        if (self.case.recipe.get('id') != 'R03' or not fixture.original_mount or fixture.interrupted_mount is not None
                or grant.get('interruption', {}).get('released') is not False
                or self.case.retained or self.case.status != 'PASS'):
            raise ValueError('Unexpected directory worker interruption')
        try:
            binding = grant['interruption']['binding']
            fixture.interrupted_mount = fixture.original_mount
            sent = fixture.interrupt_worker(binding, fixture.original_mount)
            self.case.add_evidence('fault-worker', binding | {'signal': sent})
        except (OSError, ValueError, KeyError, TypeError) as error:
            self.case.add_evidence('fault-worker-error', self.case.error_location(error))
            binding = sent = None
        return dict(binding=binding, signal=sent, retained=self.case.retained, cleanup=self.case.cleanup)

    def check_isolation(self):
        fixture = self.directory
        if (self.case.retained or not self.granted_inventory or not fixture.cipher
                or self.granted_inventory.get('valid') is not True):
            return
        try:
            if (not self.commands_closed() or fixture.mounted()
                    or mount_root_metadata(fixture.point.lstat()) != fixture.underlay
                    or mount_root_metadata(fixture.vault.lstat()) != fixture.cipher):
                return
            current = fixture.directory_processes()
            original = self.record['directory'].get('processes', current)
            if (not original or current and current != original
                    or any(fixture.adapter.process(pid, fixture.probe) != {'absent': True} for pid in original)):
                return
            if fixture.backing_action('observe', 'protected-backing', cleanup=True) != fixture.backing:
                return
            after = fixture.inventory('protected-storage', cleanup=True)
            if not self.case.retained and fixture.storage_restored(self.granted_inventory, after):
                self.record['isolated'] = {'scope': 'storage', 'inactive_processes': original}
                self.case.add_evidence('isolated-resources', self.record['isolated'])
                self.isolated = True
        except (OSError, ValueError, KeyError, TypeError):
            return

    def directory_state(self):
        fixture = self.directory
        state = fixture.directory_state()
        if not state['mounted'] and not state['sessions']:
            if mount_root_metadata(fixture.point.lstat()) != fixture.underlay:
                state['underlay_changed'] = True
            elif not fixture.processes_exited():
                state['processes_unresolved'] = True
            else:
                grant = self.record['directory']
                if getattr(fixture, 'interrupted_mount', None) is not None:
                    grant['interruption']['released'] = True
                    fixture.interrupted_mount = None
                fixture.original_mount = None
                fixture.processes = ()
                grant['mount'] = None
                self.observe_session('closed')
                self.save('active')
        return state

    def recipient(self, request, *values):
        from .file_crypto.gpg_recipients_fixture import GnuPGRecipients

        if request == 'recipient-home':
            recipe = self.case.recipe
            if (self.recipients or 'files' not in self.record
                    or 'agents-closed' not in self.case.planned['assertions']):
                raise ValueError('Unexpected recipient grant')
            exits = tuple(recipe['parameters'].get('gpg_agent_exit_codes', [0]))
            self.save('preparing-recipients')
            self.recipients = GnuPGRecipients(self.case, self.inputs, accepted_agent_exits=exits)
            self.record['recipients'] = {'path': str(self.recipients.root), 'identity': self.recipients.root_id}
            self.save('active')
            return str(self.recipients.root), self.recipients.root_id
        if self.recipients:
            if request == 'recipient-agent':
                return self.recipients.start_agent(*values)
            if request == 'recipient-live':
                return self.recipients.live()
            if request == 'recipient-close':
                if not self.case.retained and not self.commands_closed():
                    self.case.retained.append({'kind': 'case-work', 'operation': str(self.case.work), 'reason': 'protocol'})
                result = self.recipients.close()
                self.record['recipients']['released'] = result['clean'] is True
                self.save('releasing')
                return result, self.case.retained
        raise ValueError('Missing recipient grant')

    def release_trees(self, names):
        self.save('releasing')
        if self.record['pending'] or self.case.retained or not self.commands_closed():
            return {'clean': False, 'problem': 'unresolved-ownership', 'trees': {}}
        trees = self.record['trees']
        result = cleanup_private_trees(self.case, names, expected=trees)
        if result['clean']:
            # A later check must find each released path absent, even if the inode returns.
            for name in names:
                if name in trees:
                    trees[name] = None
        return result

    def finish(self, *, complete, reboot=False):
        if reboot:
            self.save('reboot')
            self.case.resources_sha256 = hashlib.sha256(json_bytes(self.record)).hexdigest()
            return
        case = self.case
        files = self.record.get('files')
        try:
            if self.recipients and self.recipients.closed is None:
                closed, _ = self.recipient('recipient-close')
                case.add_evidence('recipient-agent-close', closed)
            trees = self.record['trees']
            pending = self.record['pending']
            private = self.binding['cleanup'] == 'private-files-removed'
            if pending and all(not os.path.lexists(case.work / name) for name in pending):
                pending.clear()
            if files:
                result = self.release_trees(('payload', 'home', 'tmp'))
                record_release(case, files, result)
            elif trees and not case.retained and (case.cleanup in {'clean', 'not-needed'} or
                                                 private and not complete and not case.steps):
                if not self.release_trees(tuple(trees))['clean']:
                    case.cleanup = 'retained'
            if pending or ('bsd_mount' in self.record and not self.record['bsd_mount'].get('released')):
                case.cleanup = 'retained'
            if case.retained and case.cleanup in {'clean', 'not-needed'}:
                case.cleanup = 'unknown'
            if 'home_mount' in self.record and case.cleanup in {'clean', 'not-needed'}:
                from .linux.fuse_mounts import release_parent
                try:
                    if not self.commands_closed():
                        raise ValueError('The FUSE commands have not stopped')
                    release_parent(case.work, self.record)
                except (OSError, ValueError):
                    case.cleanup = 'retained'
            retained = case.cleanup in {'retained', 'unknown'}
            if not retained:
                for session in self.record.get('sessions', []):
                    session['status'] = 'released'
            self.save('retained' if retained else 'closed')
            if retained:
                case.add_evidence('resource-grant', {'sha256': hashlib.sha256(json_bytes(self.record)).hexdigest()})
        except (OSError, ValueError, KeyError, TypeError):
            case.cleanup = 'retained'
            raise
        finally:
            if case.cleanup in {'retained', 'unknown'} and not case.retained:
                case.retained.append({'kind': 'case-work', 'operation': str(case.work), 'reason': 'protocol'})
        if complete and files and case.status == 'PASS':
            case.check('cleanup-complete', result['clean'])
