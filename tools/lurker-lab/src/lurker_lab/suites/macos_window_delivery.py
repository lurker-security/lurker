"""Confirm delivery of the suite's own input to one process, without reading keystrokes."""

from contextlib import ExitStack, contextmanager
import ctypes as ct
import secrets
import time

from .macos_window_server import bind


# kCGEventLeftMouseDown/Up, kCGEventKeyDown/Up and kCGEventFlagsChanged.
EVENTS = (1, 2, 10, 11, 12)
USER_DATA = 42  # kCGEventSourceUserData
CALLBACK = ct.CFUNCTYPE(ct.c_void_p, ct.c_void_p, ct.c_uint32, ct.c_void_p, ct.c_void_p)


class MacInputDelivery:
    def __init__(self, graphics):
        cf = ct.CDLL('/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation')
        ref, unsigned = ct.c_void_p, ct.c_uint32
        self.tap = bind(graphics, 'CGEventTapCreateForPid', ref, ct.c_int, unsigned, unsigned, ct.c_uint64, CALLBACK, ref)
        self.enabled = bind(graphics, 'CGEventTapIsEnabled', ct.c_bool, ref)
        self.set_tag = bind(graphics, 'CGEventSetIntegerValueField', None, ref, unsigned, ct.c_int64)
        self.get_tag = bind(graphics, 'CGEventGetIntegerValueField', ct.c_int64, ref, unsigned)
        self.source = bind(cf, 'CFMachPortCreateRunLoopSource', ref, ref, ref, ct.c_long)
        self.invalidate = bind(cf, 'CFMachPortInvalidate', None, ref)
        self.loop = bind(cf, 'CFRunLoopGetCurrent', ref)
        self.add = bind(cf, 'CFRunLoopAddSource', None, ref, ref, ref)
        self.remove = bind(cf, 'CFRunLoopRemoveSource', None, ref, ref, ref)
        self.run = bind(cf, 'CFRunLoopRunInMode', ct.c_int, ref, ct.c_double, ct.c_bool)
        self.mode = ref.in_dll(cf, 'kCFRunLoopDefaultMode').value
        self.awaiting = []
        self.port = None
        self.invalid = False

    def observe(self, proxy, kind, event, context):
        if (not event or kind not in EVENTS or not self.awaiting
                or self.get_tag(event, USER_DATA) != self.awaiting.pop(0)):
            # A disabled tap or intervening input invalidates the whole sequence.
            self.invalid = True
        else:
            self.counts[{1: 'mouse_down', 2: 'mouse_up'}.get(kind, 'keyboard')] += 1
        return event

    @contextmanager
    def watch(self, owner):
        pid = owner.target()['pid']
        self.counts = {'keyboard': 0, 'mouse_down': 0, 'mouse_up': 0}
        callback = CALLBACK(self.observe)
        with ExitStack() as stack:
            owned = owner.server.owned
            # Tail append, listen only. Never install a global or session tap.
            self.port = stack.enter_context(owned(self.tap(pid, 1, 1, sum(1 << k for k in EVENTS), callback, None)))
            if not self.port:
                raise PermissionError('Mac desktop cannot observe its own input delivery')
            stack.callback(setattr, self, 'port', None)
            stack.callback(self.invalidate, self.port)
            source = stack.enter_context(owned(self.source(None, self.port, 0)))
            loop = self.loop()
            if not source or not loop:
                raise ValueError('Mac desktop event delivery has no run loop')
            self.add(loop, source, self.mode)
            stack.callback(self.remove, loop, source, self.mode)
            yield
            self.confirm()

    def tag(self, events):
        self.confirm()
        for event in events:
            tag = secrets.randbits(63) or 1
            self.set_tag(event, USER_DATA, tag)
            self.awaiting.append(tag)

    def confirm(self):
        if not self.port:
            raise ValueError('Mac desktop input observation is not active')
        # Drain any queued input before releasing another batch and before
        # removing the tap. No event is expected during the quiet interval.
        if not self.awaiting:
            self.run(self.mode, 0, False)
        deadline = time.monotonic() + 2
        while self.awaiting and not self.invalid and time.monotonic() < deadline:
            self.run(self.mode, 0.05, True)
        if self.invalid or self.awaiting or not self.enabled(self.port):
            raise ValueError('Mac input did not reach only the original process in order')
