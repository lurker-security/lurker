"""Retire a stopped file-vault fixture only after the original boot ended."""

from inspect import getsource


def retire_interrupted(request):
    import fcntl
    import os
    from pathlib import Path
    import re
    import tempfile

    owner, transaction, boot = request["lock"], request["transaction"], request["boot"]
    if not re.fullmatch("[0-9a-f]{32}", transaction) or boot == owner["boot"] or os.uname().release != request["release"]:
        raise ValueError("A new boot on the original release is required.")
    dragonfly = owner["host_id"] == "dragonflybsd"
    if dragonfly:
        base, scope = DRAGONFLY_FIXTURE_BASE, DRAGONFLY_FIXTURE_SCOPE
        directories, queries, released = dragonfly_fixture_directories, dragonfly_fixture_queries, dragonfly_storage_released
    else:
        base, scope = OPENBSD_FIXTURE_BASE, OPENBSD_FIXTURE_SCOPE
        directories, queries, released = openbsd_fixture_directories, openbsd_fixture_queries, openbsd_crypto_released

    def check():
        guard_owner(owner, allow_confirmed_reboot=True, recovery_boot=boot)
        if not (boot_matches(boot) if dragonfly else boot_identity() == boot):
            raise ValueError("The fixture recovery boot changed.")

    check()
    root = root_path(Path(base) / transaction, True)
    journal = root_path(root / "journal", True)
    source, mount = root / "source", root / "mnt"
    with root_path(journal / "guard", single=True).open("rb") as guard:
        fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
        claim = load_json(root_path(journal / "claim.json", single=True).read_bytes())
        state = load_json(root_path(journal / "state.json", single=True).read_bytes())
        if (claim["scope"] != scope or claim["lock"] != owner or claim["transaction"] != transaction
                or claim["source_parent"] != str(source) or claim["mountpoint"] != str(mount)
                or claim["image"] != str(source / "image") or claim.get("reboot")):
            raise ValueError("The storage claim differs from the original file fixture.")
        if state.get("retired_after_boot") == boot and state["status"] == "retired":
            if os.path.lexists(source) or os.path.lexists(mount):
                raise ValueError("The retired fixture has been replaced.")
            return dict(transaction=transaction, retired=True)
        if state["status"] not in {"prepared", "open", "closed"}:
            raise ValueError("The fixture has an unknown storage state.")
        directories(claim, mounted=False)
        if dragonfly:
            original = dragonfly_fixture_source(claim)[0]
            if claim["source"] != original:
                raise ValueError("The DragonFly image was never bound.")
        else:
            original = openbsd_fixture_image(claim)
        # An interrupted create can leave an image before the original bind.
        # Include its observed inode in both native attachment checks.
        with tempfile.TemporaryDirectory(dir=journal) as trace:
            release = released(claim | {"source": original}, None, queries(Path(trace)))
        check()
        directories(claim, mounted=False)
        current = dragonfly_fixture_source(claim)[0] if dragonfly else openbsd_fixture_image(claim)
        if current != original:
            raise ValueError("The private image changed during the release checks.")
        os.unlink(claim["image"])
        source.rmdir()
        mount.rmdir()
        state.update(status="retired", pending_action=None, current_chain=None, release=release, retired_after_boot=boot)
        save_record(journal / "state.json", state)
        return dict(transaction=transaction, retired=True)


def retirement_program(host):
    from ..dragonfly import dragonfly_storage_fixture
    from ..openbsd import openbsd_storage_fixture

    module = {"openbsd": openbsd_storage_fixture, "dragonflybsd": dragonfly_storage_fixture}[host]
    return module.fixture_library() + "\n" + getsource(retire_interrupted) + """
request = load_json(sys.stdin.buffer.read(32768))
print(json.dumps(retire_interrupted(request)))
"""
