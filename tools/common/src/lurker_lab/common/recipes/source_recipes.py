"""Frozen Build source assertions shared with historical round replay."""

from lurker_lab.common.inventory import HOST_IDS
from .release_profile import LINUX
from lurker_lab.common.validation import digest


WORKSPACE = ["lurker-cli", "lurker-core", "lurker-desktop", "lurker-helper"]


def allowed_skips(host):
    result = []
    if host != "freebsd":
        result.extend("test_freebsd_cryptomator_build.RetainedNativeInputs." + name for name in (
            "test_native_profile_preserves_actual_freebsd_layout",
            "test_native_profile_rejects_linux_mode_width",
            "test_source_transform_has_genuine_platform_and_no_linux_abi",
            "test_genuine_provider_is_registered_in_rebuilt_descriptor"))
        result.extend("test_build_freebsd_lkl.ExternalHostToolInputs." + name for name in (
            "test_native_host_fuse_metadata_rejects_wrong_abi_or_loader_provider",
            "test_native_channel_delegation_init_failure_and_single_descriptor_close",
            "test_native_restore_failure_poison_keeps_process_alive_and_blocks_requests"))
    if host != "openbsd":
        result.extend((
            "test_build_openbsd_lkl.NativeTools.test_actual_gnu_object_format_and_tool_inventory",
            "test_build_openbsd_lkl.NativeMemory.test_real_stack_bounds_and_collision_preserving_mmap",
            "test_build_openbsd_lkl.NativeTimer.test_monotonic_refcounted_timer_and_explicit_quiescence"))
        result.append("test_build_openbsd_lkl.NativeTools.test_declared_native_bc_is_recorded_and_only_privately_aliased")
        result.extend("test_build_openbsd_lkl.AdapterInputs." + name for name in (
            "test_real_pinned_patch_context_and_shutdown_boundary",
            "test_native_signal_aliases_restored_after_reviewed_import",
            "test_native_endian_and_unchanged_elf_file_format_header"))
    if host not in LINUX:
        result.extend("test_cryfs_exclusive_publication.ExclusivePublicationTests." + name for name in (
            "test_absent_collision_and_replace_preserve_durability_order",
            "test_eight_creators_retain_exactly_one_complete_winner",
            "test_only_unsupported_primitives_use_atomic_hardlink_fallback",
            "test_permission_and_io_errors_do_not_fallback_or_publish",
            "test_existing_winner_never_uses_fallback"))
    if host == "macos":
        result.extend((
            "test_stage_unix.PackagingPolicy.test_real_elf_dependency_audit_executes_metadata_tools_only",
            "test_linux_private_elf.PrivateElfTests.test_real_native_elf_soname_is_read_without_executing_payload",
        ))
    return sorted(result)


def assertion(identifier, expected=True, comparison="exact"):
    return {"id": identifier, "comparison": comparison, "expected": expected}


def bounded_close_recipe(host):
    if host not in HOST_IDS or host == 'macos':
        raise ValueError('bounded close control requires Linux or BSD')
    return {'schema': 1, 'key': host + '/R05/none/none/none/none/login-user/none/none/none/default', 'id': 'R05', 'host': host, 'suite': 'regression',
            'operation': 'workspace-tests', 'artifact_kind': 'source', 'timeout_seconds': 7200,
            'requires': [], 'fixture': 'source', 'privilege': 'login-user', 'phase': 'source', 'cleanup': 'none',
            'parameters': {'exact_test': 'session_close::tests::timeout_leaves_worker_alive_to_complete'},
            'assertions': [assertion('source-clean'), assertion('cargo-test-exit', 0), assertion('test-count', 1),
                           assertion('test-records-complete'), assertion('test-failure-count', 0),
                           assertion('bounded-close-control-observed')]}


def source_definitions(host, lockfile_sha256):
    if host not in HOST_IDS:
        raise ValueError("unknown native pilot profile")
    digest(lockfile_sha256)
    family = "linux" if host in LINUX else host
    target = "x86_64-unknown-" + ({"dragonflybsd": "dragonfly"}.get(family, family))
    if family == "linux":
        target += "-gnu"
    if host == "macos":
        target = "aarch64-apple-darwin"
    return [
        ("B01", "build", "workspace-check", "source", 7200, [], "source", "none",
         {"workspace": WORKSPACE, "target": target, "lockfile_sha256": lockfile_sha256},
         [assertion("source-clean"), assertion("compiler-target", target), assertion("cargo-check-exit", 0),
          assertion("compiler-artifacts-complete"), assertion("workspace-members", WORKSPACE, "set"), assertion("lockfile-preserved")]),
        ("B02", "build", "workspace-tests", "source", 7200, [], "source", "none", {},
         [assertion("source-clean")] + ([assertion("native-observer-ready")] if host == "dragonflybsd" else []) +
         [assertion("cargo-test-exit", 0),
          assertion("test-count", {"min": 1, "max": 1000000}, "integer-range"),
          assertion("test-records-complete"), assertion("test-failure-count", 0)]),
        ("B03", "build", "script-tests", "source", 7200, [], "source", "none", {"allowed_skips": allowed_skips(host)},
         [assertion("source-clean"), assertion("unittest-exit", 0),
          assertion("test-count", {"min": 1, "max": 1000000}, "integer-range"),
          assertion("unexpected-skips", []), assertion("individual-records-complete")]),
    ]
