"""Test a rejected passphrase against a closed native LUKS or VeraCrypt fixture."""

import os

from lurker_lab.suites.cases import matches_recipe
from lurker_lab.suites.file_crypto.age_passphrase import terminal_check
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from .linux_create_policy import no_private_sessions
from .linux_luks_refusal_recipe import WRONG_OPEN_ASSERTIONS, linux_luks_refusal_recipe
from lurker_lab.common.mount_paths import mount_root_metadata, open_mount_directory
from lurker_lab.suites.storage.storage_prompts import linux_prompt_context, storage_prompt_sequence
from lurker_lab.suites.storage.storage_source_digest import storage_fixture_image_hash


def observe_wrong_luks_passphrase(case, frontend, fixture, passphrase):
    case.guard()
    offset = len(case.steps)
    claim = fixture.claim
    backend = {'luks1': 'luks1', 'tcrypt': 'veracrypt'}.get(claim.get('luks_format'), 'luks')
    if (not matches_recipe(case, linux_luks_refusal_recipe(fixture.identity.host_id, backend=backend))
            or case.status != "PASS" or case.retained or fixture.case is not case or fixture.uncertain
            or [step["id"] for step in case.recipe["assertions"][offset:offset + len(WRONG_OPEN_ASSERTIONS)]]
            != list(WRONG_OPEN_ASSERTIONS)
            or fixture.state["status"] != "closed" or fixture.state["next_phase"] != 1
            or frontend.last_dispatched != "close-write" or frontend.next_action != 3):
        raise ValueError("Wrong-passphrase V04 requires its original closed native fixture")
    installed = installed_package_unchanged(frontend.state)
    case.add_evidence("wrong-open-installed-source", installed)
    case.check(WRONG_OPEN_ASSERTIONS[0], installed.get("bytes_match") is True and installed.get("admin_owned") is True)
    directory = open_mount_directory(claim["source_parent"])
    try:
        return wrong_luks_passphrase_on_image(case, frontend, fixture, claim, directory, passphrase)
    finally:
        os.close(directory)


def wrong_luks_passphrase_on_image(case, frontend, fixture, claim, directory, passphrase):
    original = None
    try:
        if mount_root_metadata(os.fstat(directory)) == claim["source_parent_identity"]:
            original = storage_fixture_image_hash(directory, claim["source"])
    except (OSError, ValueError):
        pass
    case.check(WRONG_OPEN_ASSERTIONS[1], original is not None)

    image, mountpoint = claim["image"], claim["mountpoint"]
    open_backend = {'luks1': 'luks1', 'tcrypt': 'veracrypt'}.get(claim.get('luks_format'))
    context = linux_prompt_context(fixture.identity.host_id, "open-write", image, mountpoint, fixture.owner,
                                   claim["source"], lease_tools=frontend.lease_tools, wrong_passphrase=True,
                                   open_backend=open_backend)
    argv = frontend.command_argv("open-write", image, mountpoint)
    prompts = storage_prompt_sequence(context)
    wrong = (b"B" if passphrase.startswith(b"A") else b"A") + passphrase[1:]
    closed, after, result = False, None, None
    try:
        result = case.private_terminal_operation("wrong-passphrase", argv, case.work, fixture.environment, fixture.inputs,
                                                 prompts, [wrong] * len(prompts), timeout_seconds=300,
                                                 storage_context=context)
        if result["status"] == "completed" and not case.retained:
            observed = fixture.call("verify-closed")
            state = observed["state"]
            release = state["release"]
            closed = (state["status"] == "closed" and state["next_phase"] == 1
                      and release["kernel_loops"] == release["process_references"] == 0
                      and no_private_sessions(image, mountpoint))
            after = storage_fixture_image_hash(directory, claim["source"])
    except (OSError, ValueError) as error:
        case.add_evidence("wrong-open-observation-error", {"error_type": type(error).__name__})
    finally:
        wrong = None
        if not closed or after != original:
            fixture.uncertain = True

    case.add_evidence("wrong-open-ciphertext", {"before": original, "after": after, "closed": closed})
    if result is None:
        case.check(WRONG_OPEN_ASSERTIONS[2], False)
    terminal_check(case, WRONG_OPEN_ASSERTIONS[2], result)
    case.check(WRONG_OPEN_ASSERTIONS[3], type(result["exit"]) is int and result["exit"] > 0
               and result["diagnostics"].get("no-key") is True)
    case.check(WRONG_OPEN_ASSERTIONS[4], closed)
    case.check(WRONG_OPEN_ASSERTIONS[5], after == original)
