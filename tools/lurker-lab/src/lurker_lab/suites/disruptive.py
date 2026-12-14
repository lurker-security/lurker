"""Per-host permission for disruptive QA operations."""

from lurker_lab.common.guest_reboot import require_reboot_assignment
from .execution_order import REBOOT_OPERATIONS


DISRUPTIVE_CAMPAIGNS = {"full-storage", "io-error", "power-loss"}


def is_disruptive(recipe):
    return (recipe["operation"] in REBOOT_OPERATIONS
            or recipe["operation"] in DISRUPTIVE_CAMPAIGNS
            or recipe["operation"] == "guest-reboot-policy"
            or recipe["fixture"] == "physical-sample"
            or recipe["parameters"].get("disruptive", False))


def require_qa_reboot(host):
    require_reboot_assignment(host)
    if host.allow_disruptive_tests is not True:
        raise ValueError(f"hosts.{host.id}.allow_disruptive_tests must be true for reboot tests")
