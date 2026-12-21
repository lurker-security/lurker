"""Validate a retained host before scripted recovery."""

from contextlib import contextmanager
from dataclasses import asdict
import hashlib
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

    def __init__(self, root, site, host_id):
        frozen = verify_archive(root)
        plan, sha = frozen['plan'], frozen['plan_sha256']
        identifier = plan['round']
        host = round_host(frozen, host_id)
        raw = regular_bytes(root, f'launch/{host_id}/request.json')
        request = load_json(raw)
        state = load_json(regular_bytes(root, f'launch/{host_id}/state.json'))
        dispatch = load_json(regular_bytes(root, f'launch/{host_id}/dispatch.json'))
        result = state['result']
        manifest = digest(result['manifest_sha256'])
        collection = load_json(regular_bytes(root, f'collection/{host_id}.json'))
        if (state['status'] != 'terminal' or result['status'] != 'FAIL' or result['lock_retained'] is not True
                or request['round'] != identifier or request['plan_sha256'] != sha
                or result['round'] != identifier or result['host'] != host_id
                or hashlib.sha256(raw).hexdigest() != dispatch['request_sha256']
                or json_bytes(request['host']) != json_bytes(asdict(host))
                or collection != dict(host=host_id, manifest_sha256=manifest, reason='ok', transfer='verified')):
            raise ValueError('original terminal host dispatch and collection required')
        bundle = verify_bundle(root / f'hosts/{host_id}' / manifest, identifier, host_id, sha, manifest)
        inventory = bundle.json('host.json')
        transport = SSH(site.hosts[host_id])
        identity = identify(transport)
        job = qa_directory(host.resolved_roots(identity.home), identifier)
        if (identity.record() != request['identity'] or inventory['boot_ids'] != [identity.boot]
                or inventory['cleanup'] != 'retained'
                or dispatch['job_root'] != state['root'] or Path(state['root']) != job):
            raise ValueError('original host identity, job or retention changed')
        lock = HostLock(transport, identity, request['token'], identifier)
        owner = dict(schema=1, token=request['token'], operation=identifier, machine=identity.machine,
                     boot=identity.boot, uid=identity.uid, host_id=host_id)
        output = private_directory(root / f'recovery/{host_id}')
        self.plan, self.sha, self.bundle = plan, sha, bundle
        self.transport, self.identity, self.job = transport, identity, job
        self.lock, self.owner, self.output = lock, owner, output
        self.expected = request['identity']
        self.binding = dict(schema=1, round=identifier, host=host_id, manifest_sha256=manifest)

    @contextmanager
    def restore(self, transaction):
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
            yield True
            atomic_json(output / 'proof.json', receipt)
            if identify(self.transport).record() != self.expected or lock.inspect() != owner:
                raise ValueError('Host owner changed during recovery')
            lock.release()
            if lock.inspect() is not None:
                raise ValueError('Host lock release could not be verified')
        atomic_json(output / 'released.json', receipt | {'released': True})
        self.result = receipt | {'released': True}
