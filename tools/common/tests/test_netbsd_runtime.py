"""The native package can upgrade without losing evidence of the build owners."""

import unittest
from unittest.mock import patch

from lurker_lab.common.formats import netbsd_metadata


class NetBSDRuntimeTests(unittest.TestCase):
    def test_native_build_owner_and_runtime_floor_are_checked_independently(self):
        owner = "fuse-ntfs-3g-2022.10.3nb1"
        floor = "fuse-ntfs-3g>=2022.10.3nb1"
        rows = ["@name lurker-1.0.0", "@cwd /usr/pkg", "@blddep " + owner, "@pkgdep " + floor,
                "@owner root", "@group wheel", "@cwd /usr/pkg", "@ignore", "+COMMENT",
                "@ignore", "+DESC", "@ignore", "+BUILD_INFO"]
        plist = "\n".join(rows) + "\n"
        with patch.object(netbsd_metadata, "validate_bsd_files"):
            netbsd_metadata.inspect_plist(plist.encode(), {}, "1.0.0", [owner], {})
            for changed in (plist.replace(floor, owner), plist.replace(floor, "fuse-ntfs-3g>=1"),
                            plist.replace(owner, "fuse-ntfs-3g-1")):
                with self.assertRaisesRegex(ValueError, "dependencies"):
                    netbsd_metadata.inspect_plist(changed.encode(), {}, "1.0.0", [owner], {})
