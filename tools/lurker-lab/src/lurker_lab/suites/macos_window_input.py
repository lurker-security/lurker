"""Send native input to a single original macOS desktop process."""

from contextlib import ExitStack
import ctypes as ct

from .macos_window_delivery import MacInputDelivery
from .macos_window_server import bind


class CGPoint(ct.Structure):
    _fields_ = [('x', ct.c_double), ('y', ct.c_double)]


class MacWindowInput:
    def __init__(self, server, child, binary, window):
        if set(window) != {'pid', 'window', 'width', 'height'} or child.pid != window['pid']:
            raise ValueError('Mac desktop input requires the original child window')
        self.server, self.child, self.binary, self.window = server, child, binary, window.copy()
        graphics = ct.CDLL('/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics')
        ref = ct.c_void_p
        self.delivery = MacInputDelivery(graphics)
        self.approved = bind(graphics, 'CGPreflightPostEventAccess', ct.c_bool)
        self.mouse = bind(graphics, 'CGEventCreateMouseEvent', ref, ref, ct.c_uint32, CGPoint, ct.c_uint32)
        self.key = bind(graphics, 'CGEventCreateKeyboardEvent', ref, ref, ct.c_uint16, ct.c_bool)
        self.unicode = bind(graphics, 'CGEventKeyboardSetUnicodeString', None, ref, ct.c_ulong, ct.POINTER(ct.c_uint16))
        self.flags = bind(graphics, 'CGEventSetFlags', None, ref, ct.c_uint64)
        self.post = bind(graphics, 'CGEventPostToPid', None, ct.c_int, ref)

    def target(self):
        pid = self.child.pid
        if self.child.poll() is None and self.server.executable(pid) == self.binary:
            current = self.server.visible(pid, position=True)
            if (current and all(current.get(field) == value for field, value in self.window.items())
                    and self.server.focused(pid) is True):
                return current
        raise ValueError('Mac desktop input lost the original window')

    def dispatch(self, target, *events):
        if not all(events) or self.target() != target or not self.approved():
            raise ValueError('Mac desktop input could not preserve the original target')
        self.delivery.tag(events)
        for event in events:
            self.post(self.child.pid, event)
        self.delivery.confirm()

    def click(self, x, y):
        if not self.approved():
            raise PermissionError('Mac posted-input approval is unavailable')
        target = self.target()
        if (type(x) is not int or type(y) is not int
                or not 0 <= x < target['width'] or not 0 <= y < target['height']):
            raise ValueError('Mac desktop input point is outside the original window')
        point = CGPoint(target['x'] + x, target['y'] + y)
        # kCGEventLeftMouseDown, kCGEventLeftMouseUp, kCGMouseButtonLeft
        with self.server.owned(self.mouse(None, 1, point, 0)) as down:
            with self.server.owned(self.mouse(None, 2, point, 0)) as up:
                self.dispatch(target, down, up)

    def shortcut(self, name):
        # winit forwards Command as a separate modifier event to Slint.
        code = {'select-all': 0, 'manage': 19, 'submit': 36, 'tab': 48}[name]
        target = self.target()
        command = 1 << 20
        sequence = [(code, True, 0), (code, False, 0)]
        if name != 'tab':
            sequence = [(55, True, command), (code, True, command), (code, False, command), (55, False, 0)]
        with ExitStack() as stack:
            events = []
            for key, down, mask in sequence:
                event = stack.enter_context(self.server.owned(self.key(None, key, down)))
                if not event:
                    raise ValueError('Mac keyboard event is unavailable')
                self.flags(event, mask)
                events.append(event)
            self.dispatch(target, *events)

    def select_all(self):
        self.shortcut('select-all')

    def text(self, value):
        if not self.approved():
            raise PermissionError('Mac posted-input approval is unavailable')
        if not isinstance(value, str) or not 1 <= len(value) <= 4096 or not value.isprintable():
            raise ValueError('Mac desktop text requires bounded printable input')
        target = self.target()
        for character in value:
            words = character.encode('utf-16-le')
            length = len(words) // 2
            units = (ct.c_uint16 * length).from_buffer_copy(words)
            with self.server.owned(self.key(None, 0, True)) as down:
                with self.server.owned(self.key(None, 0, False)) as up:
                    if down and up:
                        self.flags(down, 0)
                        self.flags(up, 0)
                        self.unicode(down, length, units)
                    self.dispatch(target, down, up)
