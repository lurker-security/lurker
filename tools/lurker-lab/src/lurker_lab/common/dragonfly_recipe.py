"""DragonFly source recipe shared with historical QA archives."""

from lurker_lab.common.recipes.source_recipes import assertion
from .validation import digest


OPERATION = 'dragonfly-go-abi'
GO_VERSION = 'go version go1.26.11 dragonfly/amd64'
NATIVE_TESTS = (
    'TestNativeReadlinkAndTimes', 'TestNativeDirectoryCookies', 'TestNativeDirentBoundsAndWireSizes',
    'TestUnsupportedOperationsRemainErrors', 'TestNativeInitProtocol', 'TestNativePaddedWriteProtocol',
    'TestNativeWriteErrorProtocol', 'TestNativeTransportRefusesOrdinaryMountsAndUnrelatedDescriptors',
    'TestNativeStatfsPageUnits',
)
ABI = {'sizeof.struct fuse_init_out': 64, 'FUSE_KERNEL_VERSION': 7, 'FUSE_KERNEL_MINOR_VERSION': 28}
HELPER_CONTROLS = {'caller': True, 'unreaped_child': True, 'reaped_child': True, 'unprivileged_mutations_refused': True}


def dragonfly_abi_recipe(lockfile_sha256):
    digest(lockfile_sha256)
    return {'schema': 1, 'key': 'dragonflybsd/Y03/gocryptfs/none/none/none/login-user/none/none/none/native-go-abi',
            'id': 'Y03', 'host': 'dragonflybsd', 'suite': 'platform', 'operation': OPERATION,
            'artifact_kind': 'source', 'timeout_seconds': 1800, 'requires': [], 'fixture': 'native-go-abi',
            'privilege': 'login-user', 'phase': 'source', 'cleanup': 'none',
            'parameters': {'lockfile_sha256': lockfile_sha256},
            'assertions': [assertion('source-clean'), assertion('native-go-version', GO_VERSION),
                           assertion('freeze-exit', 0), assertion('freeze-valid'), assertion('native-abi', ABI),
                           assertion('native-build-exit', 0),
                           assertion('native-tests', [{'name': name, 'outcome': 'pass', 'exit': 0} for name in NATIVE_TESTS]),
                           assertion('native-helper-controls', HELPER_CONTROLS)]}
