"""Build a native OpenBSD candidate through the shared BSD package pipeline."""

from lurker_build.engine.bsd_build import build_bsd
from lurker_build.common.recipes.openbsd_inputs import observe_inputs


def build_openbsd(case, inputs, identity, state):
    if identity.system != 'OpenBSD' or identity.host_id != 'openbsd':
        raise ValueError('OpenBSD packaging requires its native host')
    return build_bsd(case, inputs, identity, state, observe_inputs)
