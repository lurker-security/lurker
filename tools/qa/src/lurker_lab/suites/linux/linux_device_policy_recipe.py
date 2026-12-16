"""L08 device request against a fresh owned loop, including the force flag."""

from lurker_lab.suites.planning.catalog import DIMENSIONS,LINUX,assertion,key_for
from lurker_lab.suites.schema import case_key


DEVICE_REFUSAL='Unprivileged mode supports file containers only. Use Privileged for disks and partitions.'


def linux_device_policy_recipe(host):
    if host not in LINUX:raise ValueError('L08 device refusal requires an assigned Linux host')
    dimensions=dict.fromkeys(DIMENSIONS,'none')
    dimensions.update(backend='veracrypt',role='container',source='device',
                      privilege='login-user',frontend='cli',credential='keyfile',cipher='aes',variant='device-refusal')
    key='/'.join((host,'L08',*(dimensions[name] for name in DIMENSIONS)));case_key(key)
    steps=[assertion(name) for name in ('installed-artifact-match','storage-inventory-readable','device-fixture-ready',
                                       'private-fixture-ready','refuse-terminal-protocol')]
    steps.append(assertion('refuse-exit',{'min':1,'max':255},'integer-range'))
    steps += [assertion(name) for name in ('refuse-diagnostic','device-source-unchanged','device-writes-unchanged',
              'keyfile-unchanged','sentinel-unchanged','sessions-absent','installed-source-unchanged',
              'cleanup-complete','device-released','native-inventory-restored')]
    return {'schema':1,'key':key,'id':'L08','host':host,'suite':'platform','operation':'linux-device-policy',
            'artifact_kind':'installed','timeout_seconds':300,'requires':[key_for(host,'B05')],
            'fixture':'owned-loop','privilege':'login-user','phase':'exercise','cleanup':'release-owned-device',
            'parameters':{'filesystem':None,'source':'device','fixture_bytes':536870912,'size_argument':None,'force':True,
                          'credential':'private-random-keyfile','scope':'device-refusal','physical_device_credit':False,
                          'private_diagnostics':{'refuse':{'policy':DEVICE_REFUSAL}}},'assertions':steps}
