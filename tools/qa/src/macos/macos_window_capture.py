"""Read only the client area of the original Mac window. Keep no native metadata."""

from contextlib import ExitStack
import ctypes as ct
import os
from pathlib import Path
import stat
import struct
import subprocess
from tempfile import TemporaryDirectory
import zlib

from .macos_window_server import bind


WIDTH, HEIGHT = 1160, 820
CAPTURE = '/usr/sbin/screencapture'
PNG = b'\x89PNG\r\n\x1a\n'
LIMIT = 24 * 1024**2


def encode_png(rgb):
    """Write one 8-bit RGB image with no extra chunks."""
    def chunk(name, payload):
        return struct.pack('>I', len(payload)) + name + payload + struct.pack('>I', zlib.crc32(name + payload))

    row = WIDTH * 3
    if len(rgb) != row * HEIGHT:
        raise ValueError('Unexpected Mac client area')
    header = struct.pack('>IIBBBBB', WIDTH, HEIGHT, 8, 2, 0, 0, 0)
    scanlines = b''.join(b'\0' + rgb[n:n + row] for n in range(0, len(rgb), row))
    return PNG + chunk(b'IHDR', header) + chunk(b'IDAT', zlib.compress(scanlines)) + chunk(b'IEND', b'')


def read_capture(path, height):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_nlink != 1 or not 33 <= info.st_size <= LIMIT):
            raise ValueError('Invalid Mac window capture file')
        data = stream.read(LIMIT + 1)
    if len(data) != info.st_size or not data.startswith(PNG + b'\0\0\0\rIHDR'):
        raise ValueError('Invalid Mac window capture')
    size = struct.unpack_from('>II', data, 16)
    if size not in {(WIDTH, height), (2 * WIDTH, 2 * height)}:
        raise ValueError('Mac window dimensions changed during capture')
    return data


class CGRect(ct.Structure):
    _fields_ = [(name, ct.c_double) for name in ('x', 'y', 'width', 'height')]


class MacWindowCapture:
    def __init__(self, environment):
        self.environment = environment
        cf = ct.CDLL('/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation')
        cg = ct.CDLL('/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics')
        ref, size = ct.c_void_p, ct.c_size_t
        self.approved = bind(cg, 'CGPreflightScreenCaptureAccess', ct.c_bool)
        self.data = bind(cf, 'CFDataCreate', ref, ref, ref, ct.c_long)
        self.provider = bind(cg, 'CGDataProviderCreateWithCFData', ref, ref)
        self.image = bind(cg, 'CGImageCreateWithPNGDataProvider', ref, ref, ref, ct.c_bool, ct.c_int)
        self.space = bind(cg, 'CGColorSpaceCreateDeviceRGB', ref)
        self.context = bind(cg, 'CGBitmapContextCreate', ref, ref, size, size, size, size, ref, ct.c_uint32)
        self.draw = bind(cg, 'CGContextDrawImage', None, ref, CGRect, ref)

    def pixels(self, server, data, height):
        # Draw once at logical size. Quartz converts the display profile and pixel format.
        buffer = ct.create_string_buffer(WIDTH * height * 4)
        with ExitStack() as stack:
            def own(item):
                if not item:
                    raise ValueError('Mac window image conversion failed')
                return stack.enter_context(server.owned(item))

            provider = own(self.provider(own(self.data(None, data, len(data)))))
            image = own(self.image(provider, None, True, 0))
            # kCGBitmapByteOrder32Big and kCGImageAlphaPremultipliedLast give RGBA bytes.
            context = own(self.context(buffer, WIDTH, height, 8, WIDTH * 4, own(self.space()), 0x4001))
            self.draw(context, CGRect(0, 0, WIDTH, height), image)
        rgba = buffer.raw[-WIDTH * HEIGHT * 4:]
        rgb = bytearray(WIDTH * HEIGHT * 3)
        for channel in range(3):
            rgb[channel::3] = rgba[channel::4]
        return bytes(rgb)

    def __call__(self, ui):
        owner = ui.owner
        ui.verify()
        owner.delivery.confirm()
        window = owner.target()
        number, height = window['window'], window['height']
        if (type(number) is not int or not 0 < number < 2**32 or window['pid'] != owner.child.pid
                or window['width'] != WIDTH or not HEIGHT <= height <= HEIGHT + 80):
            raise ValueError('Invalid Mac target window')
        if not self.approved():
            raise PermissionError('Mac window capture access is unavailable')
        with TemporaryDirectory(dir=self.environment['TMPDIR']) as directory:
            path = Path(directory) / 'window.png'
            # Never permit whole-screen, rectangular or interactive capture.
            result = subprocess.run([CAPTURE, '-x', '-o', '-l' + str(number), '-t', 'png', str(path)],
                                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                    env=self.environment, timeout=5)
            if owner.target() != window:
                raise ValueError('Mac target changed during capture')
            owner.delivery.confirm()
            if not self.approved():
                raise PermissionError('Mac window capture is unavailable')
            if result.returncode:
                raise ValueError('Mac window capture failed')
            data = read_capture(path, height)
        return self.pixels(owner.server, data, height)
