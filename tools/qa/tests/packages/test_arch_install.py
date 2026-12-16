from types import SimpleNamespace

from lurker_lab.suites.packages.arch_install import cycle_arch, install_arch
from packages import test_rpm_install as fixtures


class ArchLifecycleProtocolControls(fixtures.RpmLifecycleProtocolControls):
    installer, cycler = staticmethod(install_arch), staticmethod(cycle_arch)
    builder_name = 'build_arch'

    def setUp(self):
        super().setUp()
        self.identity = SimpleNamespace(host_id='archlinux', system='Linux', distribution='arch', arch='x86_64', sudo='/usr/bin/sudo')
