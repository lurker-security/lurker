"""Journal login-user loader queries with separate channels and retained owners."""

from pathlib import Path

from lurker_lab.common.commands import utc_now
from lurker_lab.common.checks.native_probe import NativeProbeTimeout, native_query
from lurker_lab.suites.schema import timestamp


class IsolationLoaderQuery:
    def __init__(self, case):
        case.guard()
        self.case = case
        self.root = case.work/'isolation-loader'
        self.root.mkdir(mode=0o700)
        self.counter = 0

    def __call__(self, argv):
        self.case.guard()
        remaining = int((timestamp(self.case.plan['deadline'])-utc_now()).total_seconds())
        if remaining <= 0:
            raise TimeoutError('round deadline passed before isolated loader observation')
        self.counter += 1
        label = 'isolation-loader-'+str(self.counter)
        try:
            result = native_query(self.root, label, argv, timeout=min(60, remaining), limit=1024*1024)
        except Exception as error:
            resource = {'kind': 'native-query', 'operation': str(self.root/label), 'reason': 'ownership'}
            if isinstance(error, NativeProbeTimeout):
                resource.update(error.activity, kind='process', reason='timeout')
            self.case.retained.append(resource)
            self.case.cleanup = 'unknown'
            self.case.add_evidence(label+'-refused', {'error_type': type(error).__name__, 'resource': resource})
            raise
        stdout = Path(result['stdout']['path']).read_bytes()
        stderr = Path(result['stderr']['path']).read_bytes()
        logs = {name: self.case.add_log(label+'-'+name, data) for name, data in (('stdout', stdout), ('stderr', stderr))}
        self.case.add_evidence(label, result | {'published_logs': logs})
        return {'exit': result['exit'], 'stdout': stdout.decode('utf-8'), 'stderr': stderr.decode('utf-8')}
