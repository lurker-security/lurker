from types import SimpleNamespace

from lurker_lab.suites.packages.gentoo_install import cycle_gentoo, install_gentoo
from packages import test_rpm_install as fixtures


class GentooLifecycleProtocolControls(fixtures.RpmLifecycleProtocolControls):
    installer, cycler = staticmethod(install_gentoo), staticmethod(cycle_gentoo)
    builder_name = 'build_gentoo'

    def setUp(self):
        super().setUp()
        self.identity = SimpleNamespace(host_id='gentoo', system='Linux', distribution='gentoo', arch='x86_64', sudo='/usr/bin/sudo')
