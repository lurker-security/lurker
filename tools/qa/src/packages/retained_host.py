"""Validate a retained host before scripted recovery."""

from contextlib import contextmanager
from dataclasses import asdict
import hashlib
from inspect import getsource
from pathlib import Path
import re

from lurker_lab.common.layout import qa_directory
from lurker_lab.common.lock import HostLock
from lurker_lab.common.records import atomic_json, json_bytes
from lurker_lab.common.source import private_directory
from lurker_lab.common.transport.ssh import SSH, identify
from lurker_lab.suites.bundles import load_json, regular_bytes, verify_bundle
from lurker_lab.suites.coordinator import round_host
from lurker_lab.suites.frozen import verify_archive
from lurker_lab.suites.schema import digest


GRANT_TOOLS = """
import hashlib, json, sys
from pathlib import Path
request = json.load(sys.stdin)
tools = Path(request['tools'])
if hashlib.sha256(tools.read_bytes()).hexdigest() != request['tools_sha256']:
    raise ValueError('The original tools changed')
sys.path.insert(0, str(tools))
"""

RELEASE_GRANTS = GRANT_TOOLS + """
from lurker_lab.suites.resources import release_recorded_trees
print(json.dumps([release_recorded_trees(**grant, after_boot=request['after_boot']) for grant in request['grants']]))
"""


def late_exit_program(observer, *, release):
    """Apply the adapter check to a single retained command on the original boot."""
    from ..resources import release_recorded_trees, retained_grant

    action = ("print(json.dumps([release_recorded_trees(**grant, verify_exit=verify_exit)]))" if release else
              "retained_grant(**grant, verify_exit=verify_exit)\nprint('true')")
    return '\n'.join((GRANT_TOOLS, """import os
from types import SimpleNamespace
from lurker_lab.common.records import atomic_json, bounded_regular_file, load_json
from lurker_lab.suites.resources import TREES, cleanup_private_trees, commands_closed, directory_id
""", getsource(retained_grant), getsource(release_recorded_trees), getsource(observer), f"""
grant, = request['grants']
if request['after_boot']:
    raise ValueError('The original boot changed')
def verify_exit(work):
    return {observer.__name__}(work, request['terminal'])
""", action))


def recorded_grants(bundle, plan, host, job, plan_sha256):
    interrupted = (bundle.json('evidence/interruption.json')
                   if 'evidence/interruption.json' in bundle.files else {})
    retained = set(bundle.json('host.json')['retained'])
    for row in plan['plan']:
        if row['host'] != host:
            continue
        prefix = hashlib.sha256(row['key'].encode()).hexdigest()
        if prefix not in retained:
            continue
        path = f'evidence/{prefix}-resource-grant.json'
        if path in bundle.files:
            stamp = bundle.json(path)['sha256']
        elif (interrupted.get('current', {}).get('key') == row['key']
              and 'resources_sha256' in interrupted):
            stamp = interrupted['resources_sha256']
        else:
            continue  # Earlier workers have no private grant record.
        yield dict(job=str(job), host=host, plan_sha256=plan_sha256, key=row['key'],
                   recipe_sha256=row['recipe_sha256'], sha256=digest(stamp))


def run(target, python, program, request, *, admin=False, timeout=120):
    argv = [target.identity.sudo, '-n'] if admin else []
    result = target.transport.run([*argv, python, '-I', '-S', '-B', '-c', program],
                                  data=json_bytes(request), timeout=timeout, check=False)
    if result.returncode or result.stderr:
        # Only show a fixed exception class and source line. Keep native output private.
        frames = re.findall(rb'line (\d+), in ([a-zA-Z0-9_]+)', result.stderr)
        location = b' '.join(frames[-1]).decode('ascii') if frames else 'unknown'
        raise ValueError(f"Recovery stopped at {location} in {request.get('action', 'terminal')}.")
    return load_json(result.stdout)


class RetainedHost:
    """Use under the round collection lock."""

    grants = ()

    def __init__(self, root, site, host_id, *, after_boot=False, allow_failed_install=False,
                 allow_incomplete_case=False):
        frozen = verify_archive(root)
        plan, sha = frozen['plan'], frozen['plan_sha256']
        identifier = plan['round']
        host = round_host(frozen, host_id)
        raw = regular_bytes(root, f'launch/{host_id}/request.json')
        request = load_json(raw)
        state = load_json(regular_bytes(root, f'launch/{host_id}/state.json'))
        dispatch = load_json(regular_bytes(root, f'launch/{host_id}/dispatch.json'))
        collection = load_json(regular_bytes(root, f'collection/{host_id}.json'))
        manifest = digest(collection['manifest_sha256'])
        stopped = after_boot and state['status'] == 'stopped' and state['lock_retained'] is True
        self.failed_install = (allow_failed_install and not after_boot and state['result']['status'] == 'INCOMPLETE')
        self.incomplete_case = (allow_incomplete_case and not after_boot and not self.failed_install
                                and state['result']['status'] == 'INCOMPLETE')
        if not stopped:
            result = state['result']
            if (state['status'] != 'terminal' or result['lock_retained'] is not True
                    or (result['status'] != 'FAIL' and not self.failed_install and not self.incomplete_case)
                    or result['round'] != identifier or result['host'] != host_id or result['manifest_sha256'] != manifest
                    or dispatch['job_root'] != state['root']):
                raise ValueError('The terminal result differs from the collection.')
        if (request['round'] != identifier or request['plan_sha256'] != sha
                or hashlib.sha256(raw).hexdigest() != dispatch['request_sha256']
                or json_bytes(request['host']) != json_bytes(asdict(host))
                or collection != dict(host=host_id, manifest_sha256=manifest, reason='ok', transfer='verified')):
            raise ValueError('original terminal host dispatch and collection required')
        bundle = verify_bundle(root / f'hosts/{host_id}' / manifest, identifier, host_id, sha, manifest)
        inventory = bundle.json('host.json')
        transport = SSH(site.hosts[host_id])
        identity = identify(transport)
        job = qa_directory(host.resolved_roots(identity.home), identifier)
        original = request['identity']
        if after_boot:
            from ..abort import stopping
            if (not stopping(root / 'launch', plan) or original['boot'] == identity.boot
                    or stopped and bundle.json('evidence/interruption.json')['request_sha256'] != dispatch['request_sha256']):
                raise ValueError('A stopped round and a later boot are required.')
        if (identity.record() != original | {'boot': identity.boot if after_boot else original['boot']}
                or inventory['boot_ids'] != [original['boot']] or inventory['cleanup'] != 'retained'
                or Path(dispatch['job_root']) != job):
            raise ValueError('original host identity, job or retention changed')
        lock = HostLock(transport, identity, request['token'], identifier)
        owner = dict(schema=1, token=request['token'], operation=identifier, machine=identity.machine,
                     boot=original['boot'], uid=identity.uid, host_id=host_id)
        output = private_directory(root / f'recovery/{host_id}')
        self.plan, self.sha, self.bundle, self.request = plan, sha, bundle, request
        self.recipes = frozen['catalog']['recipes']
        self.transport, self.identity, self.job = transport, identity, job
        self.test_in_home = host.test_in_home
        self.lock, self.owner, self.output = lock, owner, output
        self.expected = identity.record()
        self.binding = dict(schema=1, round=identifier, host=host_id, manifest_sha256=manifest)
        self.grants = list(recorded_grants(bundle, plan, host_id, job, sha))
        if self.grants and hashlib.sha256(frozen['files']['tools.zip']).hexdigest() != request['tools_sha256']:
            raise ValueError('The worker tools differ from the original plan')
        if after_boot:
            self.binding['recovery_boot'] = identity.boot

    def check_grants(self, confirmation, *, release):
        if self.lock.inspect() != self.owner or identify(self.transport).record() != self.expected:
            raise ValueError('The owner changed before private file release')
        request = dict(tools=self.request['tools_path'], tools_sha256=self.request['tools_sha256'],
                       grants=self.grants, after_boot='recovery_boot' in self.binding)
        program = RELEASE_GRANTS
        if confirmation is not None:
            observer, terminal = confirmation
            request['terminal'] = dict(terminal, release=release)
            program = late_exit_program(observer, release=release)
        elif not release:
            raise ValueError('A late exit check requires an observer')
        return run(self, self.request['python'], program, request)

    @contextmanager
    def restore(self, transaction, *, confirmation=None):
        lock, output, owner = self.lock, self.output, self.owner
        receipt = self.binding | {'transaction': transaction}
        current = lock.inspect()
        if current is None:
            if load_json(regular_bytes(output, 'proof.json')) != receipt:
                raise ValueError('missing proof for an already absent lock')
            yield False
        else:
            if current != owner:
                raise ValueError('machine lock belongs to another operation')
            if confirmation is not None and self.check_grants(confirmation, release=False) is not True:
                raise ValueError('The original terminal is unresolved')
            yield True
            if self.grants:
                proof = self.check_grants(confirmation, release=True)
                if proof != [dict(sha256=grant['sha256'], released=True) for grant in self.grants]:
                    raise ValueError('The original private grants remain unresolved')
                atomic_json(output / 'released-grants.json', proof)
            atomic_json(output / 'proof.json', receipt)
            if identify(self.transport).record() != self.expected or lock.inspect() != owner:
                raise ValueError('Host owner changed during recovery')
            lock.release()
            if lock.inspect() is not None:
                raise ValueError('Host lock release could not be verified')
        atomic_json(output / 'released.json', receipt | {'released': True})
        self.result = receipt | {'released': True}
