"""Observe and close one owned macOS window through public native interfaces."""

from contextlib import contextmanager
import ctypes as ct
import math
import os


def bind(library, name, result, *arguments):
    function = getattr(library, name)
    function.restype = result
    function.argtypes = arguments
    return function


class MacWindowServer:
    def __init__(self):
        framework = '/System/Library/Frameworks/'
        cf = ct.CDLL(framework + 'CoreFoundation.framework/CoreFoundation')
        cg = ct.CDLL(framework + 'CoreGraphics.framework/CoreGraphics')
        ax = ct.CDLL(framework + 'ApplicationServices.framework/ApplicationServices')
        libproc = ct.CDLL('/usr/lib/libproc.dylib')
        ref, index, unsigned, integer = ct.c_void_p, ct.c_long, ct.c_uint32, ct.c_int
        self.release = bind(cf, 'CFRelease', None, ref)
        self.type_id = bind(cf, 'CFGetTypeID', ct.c_ulong, ref)
        self.boolean_type = bind(cf, 'CFBooleanGetTypeID', ct.c_ulong)()
        self.boolean = bind(cf, 'CFBooleanGetValue', ct.c_bool, ref)
        self.number_type = bind(cf, 'CFNumberGetTypeID', ct.c_ulong)()
        self.array_type = bind(cf, 'CFArrayGetTypeID', ct.c_ulong)()
        self.ax_type = bind(ax, 'AXUIElementGetTypeID', ct.c_ulong)()
        self.number = bind(cf, 'CFNumberGetValue', ct.c_bool, ref, index, ref)
        self.value = bind(cf, 'CFDictionaryGetValue', ref, ref, ref)
        self.count = bind(cf, 'CFArrayGetCount', index, ref)
        self.item = bind(cf, 'CFArrayGetValueAtIndex', ref, ref, index)
        self.make_string = bind(cf, 'CFStringCreateWithCString', ref, ref, ct.c_char_p, unsigned)
        self.equal = bind(cf, 'CFEqual', ct.c_bool, ref, ref)
        self.session = bind(cg, 'CGSessionCopyCurrentDictionary', ref)
        self.windows = bind(cg, 'CGWindowListCopyWindowInfo', ref, unsigned, unsigned)
        self.keys = {name: ref.in_dll(cg, 'kCGWindow' + name).value
                     for name in ('OwnerPID', 'Layer', 'Number', 'Bounds', 'Alpha')}
        self.trusted = bind(ax, 'AXIsProcessTrusted', ct.c_bool)
        self.listen_approved = bind(cg, 'CGPreflightListenEventAccess', ct.c_bool)
        self.post_approved = bind(cg, 'CGPreflightPostEventAccess', ct.c_bool)
        self.screen_capture_approved = bind(cg, 'CGPreflightScreenCaptureAccess', ct.c_bool)
        self.ax_pid = bind(ax, 'AXUIElementGetPid', integer, ref, ct.POINTER(integer))
        self.application = bind(ax, 'AXUIElementCreateApplication', ref, integer)
        self.attribute = bind(ax, 'AXUIElementCopyAttributeValue', integer, ref, ref, ct.POINTER(ref))
        self.set_timeout = bind(ax, 'AXUIElementSetMessagingTimeout', integer, ref, ct.c_float)
        self.action = bind(ax, 'AXUIElementPerformAction', integer, ref, ref)
        self.path = bind(libproc, 'proc_pidpath', integer, integer, ref, unsigned)

    @contextmanager
    def owned(self, value):
        try:
            yield value
        finally:
            if value:
                self.release(value)

    def string(self, name):
        return self.make_string(None, name.encode('ascii'), 0x08000100)  # kCFStringEncodingUTF8

    def numeric(self, value, *, real=False):
        if not value or self.type_id(value) != self.number_type:
            return None
        output = ct.c_double() if real else ct.c_int64()
        number_type = 6 if real else 4  # kCFNumberFloat64Type / kCFNumberSInt64Type
        return output.value if self.number(value, number_type, ct.byref(output)) else None

    def flag(self, value):
        if value and self.type_id(value) == self.boolean_type:
            return self.boolean(value)
        return None

    def session_value(self, session, name):
        with self.owned(self.string(name)) as key:
            return self.value(session, key)

    def readiness(self, uid):
        if uid <= 0 or uid != os.getuid() or uid != os.geteuid() or os.stat('/dev/console').st_uid != uid:
            return 'console-user-unavailable'
        with self.owned(self.session()) as session:
            if not session:
                return 'window-server-session-unavailable'
            # The first two public CGSession keys have a double S in their CFString.
            if (self.numeric(self.session_value(session, 'kCGSSessionUserIDKey')) != uid
                    or self.flag(self.session_value(session, 'kCGSSessionOnConsoleKey')) is not True
                    or self.flag(self.session_value(session, 'kCGSessionLoginDoneKey')) is not True):
                return 'inactive-login-session'
            locked = self.session_value(session, 'CGSSessionScreenIsLocked')
            if locked and self.flag(locked) is not False:
                return 'console-locked'
        return None if self.trusted() else 'accessibility-approval-unavailable'

    def executable(self, pid):
        buffer = ct.create_string_buffer(4096)  # PROC_PIDPATHINFO_MAXSIZE
        return os.fsdecode(buffer.value) if self.path(pid, buffer, len(buffer)) > 0 else None

    def visible(self, pid, *, position=False):
        # On-screen windows only. Publish metadata for this child only.
        with self.owned(self.windows(1 | 16, 0)) as windows:
            if not windows:
                return None
            matches = []
            for index in range(self.count(windows)):
                window = self.item(windows, index)
                if (self.numeric(self.value(window, self.keys['OwnerPID'])) != pid
                        or self.numeric(self.value(window, self.keys['Layer'])) != 0):
                    continue
                matches.append(window)
            if len(matches) != 1:
                return None
            window = matches[0]
            number = self.numeric(self.value(window, self.keys['Number']))
            alpha = self.numeric(self.value(window, self.keys['Alpha']), real=True)
            bounds = self.value(window, self.keys['Bounds'])
            if not number or not alpha or not bounds:
                return None
            dimensions = {}
            axes = ('Width', 'Height', 'X', 'Y') if position else ('Width', 'Height')
            for name in axes:
                with self.owned(self.string(name)) as key:
                    size = self.numeric(self.value(bounds, key), real=True)
                minimum, maximum = (-65536, 65536) if name in ('X', 'Y') else (100, 32768)
                if size is None or not math.isfinite(size) or not minimum <= size <= maximum:
                    return None
                dimensions[name.lower()] = round(size)
            return {'pid': pid, 'window': number, **dimensions}

    @contextmanager
    def ax_value(self, element, name):
        output = ct.c_void_p()
        with self.owned(self.string(name)) as key:
            status = self.attribute(element, key, ct.byref(output))
        with self.owned(output.value) as value:
            yield value if status == 0 else None

    def ax_matches(self, element, name, expected):
        with self.ax_value(element, name) as value, self.owned(self.string(expected)) as text:
            return bool(value and self.equal(value, text))

    @contextmanager
    def ax_window(self, pid):
        with self.owned(self.application(pid)) as app:
            if app and self.set_timeout(app, 2.0) == 0:
                with self.ax_value(app, 'AXWindows') as windows:
                    if windows and self.type_id(windows) == self.array_type and self.count(windows) == 1:
                        target = self.item(windows, 0)
                        owner = ct.c_int()
                        if (target and self.type_id(target) == self.ax_type
                                and self.ax_pid(target, ct.byref(owner)) == 0 and owner.value == pid
                                and self.ax_matches(target, 'AXRole', 'AXWindow')
                                and self.ax_matches(target, 'AXTitle', 'Lurker')):
                            yield app, target
                            return
        yield None, None

    def focused(self, pid):
        if self.readiness(os.getuid()):
            return False
        with self.ax_window(pid) as (app, window):
            if not window:
                return False
            with (self.ax_value(app, 'AXFrontmost') as front,
                  self.ax_value(app, 'AXFocusedWindow') as focused,
                  self.ax_value(window, 'AXMinimized') as minimized,
                  self.ax_value(window, 'AXSheets') as sheets):
                return bool(self.flag(front) is True and self.flag(minimized) is False
                            and focused and self.equal(window, focused)
                            and (not sheets or self.type_id(sheets) == self.array_type and not self.count(sheets)))

    def normal_close(self, window, binary):
        pid = window['pid']
        with self.ax_window(pid) as (_, target):
            if not target:
                return False
            with self.ax_value(target, 'AXCloseButton') as button, self.owned(self.string('AXPress')) as press:
                return bool(button and self.type_id(button) == self.ax_type
                            and self.executable(pid) == binary and self.visible(pid) == window
                            and self.action(button, press) == 0)
