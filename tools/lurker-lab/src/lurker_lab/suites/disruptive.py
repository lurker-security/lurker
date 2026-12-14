"""Per-host permission for disruptive QA operations."""

from lurker_lab.common.guest_reboot import require_reboot_assignment


def require_qa_reboot(host):
    require_reboot_assignment(host)
    if host.allow_disruptive_tests is not True:
        raise ValueError(f"hosts.{host.id}.allow_disruptive_tests must be true for reboot tests")
