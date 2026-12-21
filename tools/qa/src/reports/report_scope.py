"""Use the same installed product cases for the command and offline reports."""

from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.suites.bundles import load_json
from ..planning.groups import OPERATIONS
from ..planning.qa_catalog import qa_catalog
from .rendering import report_asset


def report_labels():
    return load_json(report_asset("report-labels.json"))


def product_catalog():
    catalog, rows = qa_catalog(reboot_hosts=set(HOST_IDS) - {"macos"})
    return {row["key"]: catalog["recipes"][row["recipe_sha256"]] for row in rows if row["id"] not in OPERATIONS}


def report_scope():
    return dict.fromkeys(product_catalog(), "Registered")
