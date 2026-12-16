"""Build a native NetBSD candidate through the shared BSD package pipeline."""

from lurker_lab.build.bsd_build import build_bsd
from lurker_lab.common.recipes.netbsd_inputs import observe_inputs


def build_netbsd(case, inputs, identity, state):
    if identity.system != 'NetBSD' or identity.host_id != 'netbsd':
        raise ValueError('NetBSD packaging requires its native host')
    return build_bsd(case, inputs, identity, state, observe_inputs)
