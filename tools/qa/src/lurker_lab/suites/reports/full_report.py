"""Publish one portable, deterministic all-host report from coordinator archives."""

from pathlib import Path

from lurker_lab.common.records import atomic_bytes
from lurker_lab.suites.collection import collection_lock
from .full_report_data import full_report_data
from .rendering import render, report_asset
from .report_archive import read_rounds
from .report_scope import report_labels, report_scope
from .report_supplements import read_supplements


def full_report(output_roots, selected=(), *, private_logs=False):
    labels = report_labels()
    rounds = read_rounds(output_roots, selected, private_logs=private_logs)
    # Standalone evidence has no round identity. Exclude it from round-specific exports.
    supplements = {} if selected else read_supplements(output_roots, labels)
    context = full_report_data(report_scope(), labels, rounds, supplements)
    context["filtered"] = bool(selected)
    return render(report_asset("full-report.html.j2"), context, "summary")


def publish_full_report(output_roots, destination=None, selected=()):
    private_logs = destination is None
    if destination is None:
        if len(output_roots) != 1 or selected:
            raise ValueError("specify --destination for an empty, combined or filtered report")
        destination = Path(output_roots[0]) / "full-report"
    destination = Path(destination)
    for root in output_roots:
        if not Path(root).is_dir():
            raise ValueError(f"missing site output directory: {root}")
        if any(destination.resolve().is_relative_to((Path(root) / group).resolve())
               for group in ("rounds", "pilots", "campaigns", "supplemental", "signature-evidence")):
            raise ValueError("report destination overlaps an input archive")
    with collection_lock(destination, wait=True):
        page = destination / "index.html"
        atomic_bytes(page, full_report(output_roots, selected, private_logs=private_logs))
        return page
