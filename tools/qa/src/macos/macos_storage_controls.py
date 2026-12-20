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
        if window['width'] != 1160 or not 820 <= window['height'] <= 900:
            raise ValueError('unsupported Mac desktop window geometry')
        self.title = window['height'] - 820
        self.verify()

    def verify(self):
        if sha256_file(self.owner.binary) != self.desktop_digest:
            raise ValueError('Mac desktop executable changed before input')
        self.owner.target()

    def click(self, x, y):
        self.verify()
        self.owner.click(x, y + self.title)

    def replace(self, value):
        self.verify()
        self.owner.select_all()
        self.owner.text(value)
        self.owner.target()

    def field(self, y, value):
        self.click(600, y)
        self.replace(value)

    def create(self, source, password, confirmation):
        self.field(297, str(source))
        self.field(355, '512MiB')
        self.field(412, password)
        self.field(470, confirmation)

    def submit(self, action):
        if action not in {'create', 'mismatch', 'unlock', 'unmount'}:
            raise ValueError('unknown desktop action')
        self.click(1004, 780)

    def dismiss(self):
        self.verify()
        self.owner.shortcut('escape')

    def unlock(self, source, password, mountpoint):
        self.click(75, 246)
        self.field(353, str(source))
        self.field(411, str(mountpoint))
        self.field(468, password)

    def close_row(self, mountpoint):
        self.click(75, 283)
        self.field(297, str(mountpoint))
        self.submit('unmount')
