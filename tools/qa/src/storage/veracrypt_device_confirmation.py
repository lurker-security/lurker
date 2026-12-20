"""Authorize the native quick-format reply only for an original owned loop."""

import os
from pathlib import Path
import re
import stat

from lurker_lab.suites.linux.linux_ufs_device_fixture import DEVICE_BASES

QUICK_FORMAT_PROMPT = b'Are you sure you want to use Quick Format? (y=Yes/n=No) [No]:'


def veracrypt_quick_format_loop(argv, image):
    if (not isinstance(argv, list) or len(argv) != 13
            or argv[:10] != ['/usr/bin/sudo', '-n', '--', '/usr/lib/lurker/bin/lurker', 'create',
                             '--method', 'veracrypt', '--cipher', 'aes', '--filesystem']
            or argv[11] != '--force'):
        raise ValueError('VeraCrypt quick format requires the installed owned-device create command')
    filesystem, device = argv[10], argv[12]
    if filesystem not in DEVICE_BASES or not isinstance(device, str):
        raise ValueError('VeraCrypt quick format requires an admitted filesystem and loop')
    loop = re.fullmatch(r'/dev/(loop(0|[1-9][0-9]{0,6}))', device)
    if (loop is None or not isinstance(image, str)
            or re.fullmatch(re.escape(DEVICE_BASES[filesystem]) + r'/[a-f0-9]{32}/journal/image', image) is None):
        raise ValueError('VeraCrypt quick format requires the original private loop image')
    return loop[1], int(loop[2])


def verify_veracrypt_quick_format_loop(argv, image):
    name, number = veracrypt_quick_format_loop(argv, image)
    node = Path('/dev', name).lstat()
    sysfs = Path('/sys/class/block', name).resolve(strict=True)
    if (not stat.S_ISBLK(node.st_mode) or node.st_uid != 0 or node.st_rdev != os.makedev(7, number)
            or sysfs != Path('/sys/devices/virtual/block', name)
            or (sysfs / 'loop/backing_file').read_text().rstrip('\n') != image
            or (sysfs / 'loop/autoclear').read_text().strip() != '0'
            or (sysfs / 'ro').read_text().strip() != '0' or any((sysfs / 'holders').iterdir())):
        raise ValueError('The current VeraCrypt loop differs from the closed owned fixture')
