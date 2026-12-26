"""Fixed coordinator control selections and offline verification of their observations."""

from hashlib import sha256

from .bundles import load_json, regular_bytes
from .schema import digest, fields, integer


CONSOLE = "test_console_collection.ConsoleCollectionControls.test_"
REPORT = "test_report_data.ReportDataTests.test_"
PUBLICATION = "test_publication.PublicationTests.test_"
COORDINATOR = "test_coordinator.DurableCoordinatorTests.test_"
TRANSFER = "test_receive_archive.EvidenceRecoveryTests.test_"
RECOVERY = CONSOLE + "package_workers_recover_lost_launch_reply_in_the_same_command"
LATE = CONSOLE + "package_deadline_then_late_and_duplicate_delivery"
MIXED = CONSOLE + "package_prerequisites_capacity_and_product_failure_remain_independent"
ORIGINAL = {
    "T01": [CONSOLE + "alternate_aliases_and_mac_tools_keep_the_same_case_keys"],
    "T02": [COORDINATOR + "invalid_site_exits_before_dispatch_or_preparation"],
    "T03": [CONSOLE + "conflicting_host_identities_leave_the_other_hosts_eligible"],
    "T04-preflight": [MIXED, "test_qa_planner.PackagePlannerTests.test_direct_package_without_git_ssh_or_build_history"],
    "T05": [RECOVERY, TRANSFER + "recover_metadata_and_copy_without_worker_launch",
            "test_polling.PollTests.test_transport_backoff_resets_on_running_reply",
            "test_polling.PollTests.test_second_host_collects_while_first_is_unreachable"],
    "T06": [LATE, "test_qa_cli.PackageCommandTests.test_all_offline_hosts_still_publish_every_case_and_replay"],
    "T07": [LATE],
    "T08": [CONSOLE + "collection_marks_each_damaged_input_invalid",
            "test_classification.ClassificationTests.test_package_receipt_and_inventory_cannot_substitute_another_package",
            "test_receive_archive.CollectionErrorTests.test_unresolved_worker_is_not_a_product_failure_or_ssh_outage"],
    "T09": [CONSOLE + "partial_pass_and_valid_failure_prefix_in_separate_rounds",
            "test_classification.PackageOutcomeTests.test_automation_errors_preserve_product_failures"],
    "T10": [MIXED],
    "T11": [COORDINATOR + "live_timeout_retains_the_original_lock_and_collection_does_not_relaunch", LATE],
    "T12": [PUBLICATION + "changed_terminal_receipt_is_quarantined_and_original_snapshot_replays"],
    "T13": [REPORT + "both_canonical_views_share_counts_and_have_safe_verified_links"],
    "T14": ["test_bundles.BundleTests.test_unlisted_missing_and_unsafe_paths_are_rejected",
            "test_bundles.BundleTests.test_manifest_entry_replaced_by_a_symlink_is_rejected",
            REPORT + "links_cannot_leave_archive_and_reserved_url_characters_are_quoted"],
    "T15": [REPORT + "large_round_renders_every_detail_and_caps_summary_exceptions"],
    "T16": [PUBLICATION + "changed_recipe_is_incomparable_and_baseline_replays_without_the_old_archive"],
    "T17": [MIXED],
    "T18": [REPORT + "empty_scope_and_blocked_case_without_a_log_render_status"],
    "T19": [RECOVERY],
}


DAMAGED = CONSOLE + "package_integrity_worker_crash_and_script_error_are_distinct"
V2 = ORIGINAL | {key: [*ORIGINAL[key], DAMAGED] for key in ("T08", "T09")}
PRODUCT = "reports.test_product_packages.ProductReportTests.test_"
SCOPE = "planning.test_qa_catalog.PermissionSelection.test_"
V3 = V2 | {
    "T04-preflight": [MIXED, "test_qa_planner.PackagePlannerTests.test_build_assignment_without_ssh_or_package_copy",
                      SCOPE + "package_qa_never_constructs_source_or_build_cases",
                      SCOPE + "disk_permissions_do_not_enable_disabled_procedures"],
    "T13": [PRODUCT + "closed_package_replays_with_matching_files_and_links",
            PRODUCT + "copied_reports_verify_without_a_site_or_archive"],
    "T14": [*V2["T14"][:2], PRODUCT + "changed_missing_extra_and_linked_files_fail_verification",
            PRODUCT + "broken_or_external_link_and_missing_anchor_are_rejected",
            PRODUCT + "evidence_has_to_match_the_case_after_copy"],
    "T15": [PRODUCT + "a_new_top_manifest_cannot_hide_an_invalid_host_or_bad_summary",
            PRODUCT + "operations_cannot_add_a_product_failure_or_hide_incomplete_cleanup"],
    "T18": [PRODUCT + "missing_host_has_a_status_and_no_fabricated_log",
            PRODUCT + "changed_extra_or_missing_report_cannot_contribute_passes_or_logs"],
}
FORMAT = "coordinator-v4"
CONTROLS = V3 | {
    "T04-preflight": [*V3["T04-preflight"][:-1], SCOPE + "disabled_modules_stay_out_of_live_plans_and_worker_dispatch"],
}
SELECTIONS = {"coordinator-v1": ORIGINAL, "coordinator-v2": V2, "coordinator-v3": V3, FORMAT: CONTROLS}


def observation(output, check, run, packet):
    fields(packet, "format check observations")
    if packet["format"] not in SELECTIONS or packet["check"] != check or check not in CONTROLS:
        raise ValueError("unexpected coordinator observation")
    items = packet["observations"]
    if not isinstance(items, list) or [item["name"] for item in items] != SELECTIONS[packet["format"]][check]:
        raise ValueError("incomplete coordinator control")
    details = []
    for item in items:
        fields(item, "name sha256")
        stamp = digest(item["sha256"])
        raw = regular_bytes(output, f"control-evidence/{run}/{stamp}.json")
        if sha256(raw).hexdigest() != stamp:
            raise ValueError("coordinator trace digest changed")
        trace = load_json(raw)
        fields(trace, "name source_sha256 executed failures errors skipped output")
        digest(trace["source_sha256"])
        if trace["name"] != item["name"] or not isinstance(trace["output"], str):
            raise ValueError("unexpected coordinator test trace")
        executed, failures, errors, skipped = [integer(trace[k]) for k in ("executed", "failures", "errors", "skipped")]
        status = ("FAIL" if failures else "ERROR" if errors or executed != 1 else "BLOCKED" if skipped else "PASS")
        details.append({"name": item["name"], "status": status})
    statuses = {item["status"] for item in details}
    status = next(value for value in ("FAIL", "ERROR", "BLOCKED", "PASS") if value in statuses)
    result = {"status": status, "cases": details, "report_scope": "Coordinator fixtures " + packet["format"]}
    if status != "PASS":
        result["report_note"] = "See the recorded control trace for the unsuccessful check."
    return result
