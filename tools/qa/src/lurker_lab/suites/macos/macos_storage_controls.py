"""Drive the stock Mac desktop with guarded keyboard navigation and scoped clicks."""

from lurker_lab.common.records import sha256_file


def admit_input(case, server, uid):
    blocked = server.readiness(uid)
    if not blocked and not server.post_approved():
        blocked = 'posted-input-approval-unavailable'
    if not blocked and not server.listen_approved():
        blocked = 'input-monitoring-approval-unavailable'
    if blocked:
        case.block('display', {'capability': 'macos-desktop-session', 'reason': blocked})
    case.check('display-input-approved', True)


class MacStorageControls:
    def __init__(self, owner, desktop_digest):
        self.owner, self.desktop_digest = owner, desktop_digest
        window = owner.window
        if window['width'] != 1340 or not 860 <= window['height'] <= 940:
            raise ValueError('unsupported Mac desktop window geometry')
        self.title = window['height'] - 860
        self.expanded = False
        self.verify()

    def verify(self):
        if sha256_file(self.owner.binary) != self.desktop_digest:
            raise ValueError('Mac desktop executable changed before input')
        self.owner.target()

    def click(self, x, y):
        self.verify()
        self.owner.click(x, y + self.title)

    def replace(self, value, *, advance=True):
        self.verify()
        if advance:
            self.owner.shortcut('tab')
        self.owner.select_all()
        self.owner.text(value)
        self.owner.target()

    def create(self, source, password, confirmation):
        # The initial FocusScope precedes the five default Apple form edits.
        for value in (str(source.parent) + '/', source.name, '0.5', password, confirmation):
            self.replace(value)

    def submit(self, action):
        # Single-line TextInput consumes Return. Tab from the final edit back
        # to the outer FocusScope before testing the Create shortcut.
        self.verify()
        self.owner.shortcut('tab')
        point = {'create': (1090, 788), 'mismatch': (1090, 788), 'unlock': (1070, 806)}[action]
        self.click(*point)
        if action == 'mismatch':
            self.verify()
            self.owner.shortcut('submit')

    def manage(self):
        self.verify()
        self.owner.shortcut('manage')
        self.click(600, 530)  # Activate the drop target for manual entry.

    def unlock(self, source, password, mountpoint):
        self.click(600, 492)  # Restore the first edit after each prior lock.
        self.replace(str(source), advance=False)
        self.replace(password)
        self.replace(mountpoint)

    def close_row(self):
        # Manage retains selected-index across volume-model replacements.
        if not self.expanded:
            self.click(600, 180)
            self.expanded = True
        self.click(1070, 245)
