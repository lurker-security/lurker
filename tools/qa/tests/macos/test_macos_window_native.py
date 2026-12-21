"""Test native click coordinates with a temporary login-user window."""

import os
from pathlib import Path
import platform
import secrets
import subprocess
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

from lurker_lab.suites.macos.macos_window_input import MacWindowInput
from lurker_lab.suites.macos.macos_window_server import MacWindowServer


WINDOW = r'''
#import <AppKit/AppKit.h>
#import <CoreGraphics/CoreGraphics.h>

static int64_t tag;
static BOOL complete;

static BOOL own(NSEvent *e) {
    if (e.type != NSEventTypeLeftMouseDown && e.type != NSEventTypeLeftMouseUp) return NO;
    CGEventRef raw = e.CGEvent;
    int64_t wanted = tag + (e.type == NSEventTypeLeftMouseUp);
    return raw && CGEventGetIntegerValueField(raw, kCGEventSourceUserData) == wanted;
}

@interface Sample : NSView
@end
@implementation Sample
- (BOOL)isFlipped { return YES; }
- (void)mouseDown:(NSEvent *)event {
    if (own(event)) {
        NSPoint p = [self convertPoint:event.locationInWindow fromView:nil];
        printf("press %.0f %.0f\n", p.x, p.y);
    }
}
- (void)mouseUp:(NSEvent *)event {
    if (own(event)) {
        NSPoint p = [self convertPoint:event.locationInWindow fromView:nil];
        printf("release %.0f %.0f\n", p.x, p.y);
        complete = YES;
    }
}
@end

int main(void) {
    @autoreleasepool {
        tag = strtoll(getenv("TEST_TAG"), NULL, 10);
        if (tag <= 0) return 1;
        NSApplication *app = [NSApplication sharedApplication];
        [app setActivationPolicy:NSApplicationActivationPolicyRegular];
        NSRect rect = NSMakeRect(0, 0, 720, 420);
        NSWindow *win = [[NSWindow alloc] initWithContentRect:rect
            styleMask:NSWindowStyleMaskTitled | NSWindowStyleMaskClosable | NSWindowStyleMaskResizable
            backing:NSBackingStoreBuffered defer:NO];
        [win setReleasedWhenClosed:NO];
        win.title = @"Lurker";
        win.contentView = [[Sample alloc] initWithFrame:rect];
        [win center];
        [app finishLaunching];
        [win makeKeyAndOrderFront:nil];
        [app activateIgnoringOtherApps:YES];
        NSDate *end = [NSDate dateWithTimeIntervalSinceNow:16];
        while (!complete && end.timeIntervalSinceNow > 0 && win.isVisible) {
            @autoreleasepool {
                NSEvent *e = [app nextEventMatchingMask:NSEventMaskAny untilDate:end
                    inMode:NSDefaultRunLoopMode dequeue:YES];
                if (!e) break;
                if (own(e)) {
                    printf("window %d %.0f %.0f\n", e.windowNumber == win.windowNumber,
                           e.locationInWindow.x, e.locationInWindow.y);
                }
                if (own(e) && e.type == NSEventTypeLeftMouseUp)
                    end = [NSDate dateWithTimeIntervalSinceNow:0.5];
                [app sendEvent:e];
                [app updateWindows];
            }
        }
        [win close];
        return complete ? 0 : 2;
    }
}
'''


@unittest.skipUnless(platform.system() == 'Darwin' and os.environ.get('LURKER_LAB_NATIVE_MAC_INPUT') == '1',
                     'Requires the assigned Mac login session')
class WindowInputControl(unittest.TestCase):
    def test_bound_click(self):
        server = MacWindowServer()
        self.assertIsNone(server.readiness(os.getuid()))
        self.assertTrue(server.post_approved() and server.listen_approved())
        with TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            binary = str(root / 'sample')
            subprocess.run(['/usr/bin/clang', '-x', 'objective-c', '-framework', 'AppKit', '-framework',
                            'CoreGraphics', '-fobjc-arc', '-fmodules-cache-path=' + str(root / 'modules'),
                            '-', '-o', binary], cwd=root, input=WINDOW.encode(), timeout=60, check=True)
            tag = secrets.randbits(60) + 1
            environment = dict(HOME=str(root), PATH='/usr/bin:/bin', TMPDIR=str(root), TEST_TAG=str(tag))
            with subprocess.Popen([binary], env=environment, stdin=subprocess.DEVNULL, cwd=root,
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as child:
                deadline = time.monotonic() + 10
                while child.poll() is None and time.monotonic() < deadline:
                    window = server.visible(child.pid)
                    if window and window['width'] == 720 and server.focused(child.pid):
                        break
                    time.sleep(0.1)
                else:
                    self.fail('The sample window is unavailable.')
                time.sleep(0.5)
                self.assertEqual(server.visible(child.pid), window)
                owner = MacWindowInput(server, child, binary, window)
                with owner.delivery.watch(owner), patch.object(secrets, 'randbits', side_effect=[tag, tag + 1]):
                    owner.click(190, window['height'] - 420 + 36)
                result = child.communicate(timeout=20)[0].decode().splitlines()
                self.assertEqual(result, ['window 1 190 384', 'press 190 36', 'window 1 190 384', 'release 190 36'])
                self.assertEqual(child.returncode, 0)


if __name__ == '__main__':
    unittest.main()
