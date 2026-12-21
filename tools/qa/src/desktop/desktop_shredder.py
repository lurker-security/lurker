"""S10 sends one fixed sample to the installed Shredder form."""

import os

from lurker_lab.common.records import atomic_bytes
from .desktop_controls import TABS, _Controls, _page, _paint
from .desktop_files import SAMPLE, private_file, private_folder


WORKFLOW = "shredder-file"
STEPS = ("private-sample", "drop-accepted", "cancel-preserved", "scramble-overwritten",
         "scramble-kept", "shred-overwritten", "shred-deleted")


def exercise_shredder(owner, folder, save):
    ui = _Controls(owner, None, save, ("shredder-form",))
    ui.observe("start", lambda r: _page(r, "vault"))
    ui.click(TABS["shredder"], 36)
    ui.observe("shredder-form", lambda r: _page(r, "shredder") and _paint(r, 937, 780, "444347"))
    # Save only the empty form. The file name can appear after the first drop.
    private_folder(folder)
    sample = folder / "qa-sample"
    atomic_bytes(sample, SAMPLE)

    def check(name, ok):
        if not ok or STEPS[len(owner.features)] != name:
            raise ValueError("The desktop sample check failed.")
        owner.features.append(name)

    def selected(row):
        ui.observe("file-selected", lambda r: _page(r, "shredder", row=row) and _paint(r, 937, 780, "bd2531"))

    def confirm():
        ui.click(1004, 780)
        ui.observe("confirm", lambda r: _paint(r, 733, 556, "bd2531") and _paint(r, 614, 556, "303032"))

    with sample.open("rb", buffering=0) as stream:
        original = os.fstat(stream.fileno())

        def same(data):
            return (private_file(sample) == data and os.path.samestat(original, sample.lstat())
                    and set(folder.iterdir()) == {sample})

        check("private-sample", same(SAMPLE))
        owner.drop_sample()
        selected(133)
        check("drop-accepted", same(SAMPLE))
        confirm()
        ui.click(647, 568)
        selected(133)
        check("cancel-preserved", same(SAMPLE))

        before = SAMPLE
        for action in ("scramble", "shred"):
            if action == "shred":
                ui.click(80, 171)
                ui.observe("shred", lambda r: _page(r, "shredder", row=171) and _paint(r, 937, 780, "444347"))
                owner.drop_sample()
                selected(171)
            if not same(before):
                raise ValueError("The desktop sample changed before confirmation.")
            confirm()
            ui.click(795, 568)
            ui.observe("result", lambda r: _paint(r, 799, 477, "303032"))
            ui.click(831, 487)
            stream.seek(0)
            after = stream.read(len(before) + 1)
            check(action + "-overwritten", len(after) == len(before) and after != before and len(set(after)) > 1)
            if action == "scramble":
                check("scramble-kept", same(after))
                before = after
            else:
                check("shred-deleted", os.fstat(stream.fileno()).st_nlink == 0 and not list(folder.iterdir()))
    return tuple(owner.features) == STEPS
