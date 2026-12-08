"""L08 device request against a fresh owned loop, including the force flag."""

from .catalog import DIMENSIONS,LINUX,assertion,key_for
from .schema import case_key


DEVICE_REFUSAL='Create target must be a regular file; symlinks and devices are refused.'


def linux_device_policy_recipe(host):
    if host not in LINUX:raise ValueError('L08 device refusal requires an assigned Linux host')
    dimensions=dict.fromkeys(DIMENSIONS,'none')
    dimensions.update(backend='veracrypt',filesystem='btrfs',role='container',source='device',
                      privilege='login-user',frontend='cli',credential='keyfile',cipher='aes',variant='device-refusal')
    key='/'.join((host,'L08',*(dimensions[name] for name in DIMENSIONS)));case_key(key)
    steps=[assertion(name) for name in ('installed-artifact-match','storage-inventory-readable','device-fixture-ready',
                                       'private-fixture-ready','refuse-terminal-protocol')]
    steps.append(assertion('refuse-exit',{'min':1,'max':255},'integer-range'))
    steps += [assertion(name) for name in ('refuse-diagnostic','device-source-unchanged','device-writes-unchanged',
              'keyfile-unchanged','sentinel-unchanged','sessions-absent','installed-source-unchanged',
              'device-released','native-inventory-restored','cleanup-complete')]
    return {'schema':1,'key':key,'id':'L08','host':host,'suite':'platform','operation':'linux-device-policy',
            'artifact_kind':'installed','timeout_seconds':300,'requires':[key_for(host,'B05')],
            'fixture':'owned-loop','privilege':'login-user','phase':'exercise','cleanup':'release-owned-device',
            'parameters':{'filesystem':'btrfs','source':'device','size_gb':'0.5','force':True,
                          'credential':'private-random-keyfile','scope':'device-refusal','physical_device_credit':False,
                          'private_diagnostics':{'refuse':{'policy':DEVICE_REFUSAL}}},'assertions':steps}
