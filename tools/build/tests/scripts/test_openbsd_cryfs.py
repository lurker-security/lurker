"""Run the port's real mount wrapper with fake identities and no FUSE device."""

import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[4]
PATCH = ROOT / "lurker/native/folder/cryfs/openbsd-platform.patch"
HEADER = "src/fspp/fuse/OpenBSDPrivilege.h"


@unittest.skipUnless(shutil.which("c++"), "Requires a C++ compiler")
class OpenBSDStartupTests(unittest.TestCase):
    def test_early_refusal_restores_the_caller_before_reporting(self):
        with tempfile.TemporaryDirectory() as directory:
            subprocess.run(["git", "apply", "--include=" + HEADER, str(PATCH)], cwd=directory, check=True)
            subprocess.run(["c++", "-std=c++17", "-x", "c++", "-", "-o", "probe"],
                           input=PROBE, cwd=directory, text=True, check=True)
            env = dict(os.environ, LURKER_CRYFS_UNVEIL_PROTOCOL="1",
                       LURKER_CRYFS_CALLER_UID="1001", LURKER_CRYFS_CALLER_GID="1002")
            for mode, code, message in (
                ("refusal", 26, "LURKER_CRYFS_FAILURE fuse-main 13"),
                ("partial", 26, "LURKER_CRYFS_FAILURE authorization 1"),
                ("drop", 64, ""),
                ("exception", 0, ""),
                ("initialized", 0, ""),
                ("success", 0, ""),
            ):
                with self.subTest(mode=mode):
                    result = subprocess.run(["./probe", mode], cwd=directory, env=env,
                                            text=True, capture_output=True, timeout=5)
                    self.assertEqual((code, message), (result.returncode, result.stderr.strip()))


PROBE = r"""
#include <atomic>
#include <cassert>
#include <cerrno>
#include <climits>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unistd.h>

namespace fspp::fuse::openbsd {
std::string mode;
unsigned uid = 1001, gid = 1002;
unsigned getuid() { return uid; }
unsigned geteuid() { return uid; }
unsigned getgid() { return gid; }
unsigned getegid() { return gid; }
int setgroups(int, void*) { return 0; }
int getgroups(int, void*) { return 0; }
int setresuid(unsigned u, unsigned, unsigned) {
    if (u && mode == "drop") return -1;
    uid = u;
    errno = 0;
    return 0;
}
int setresgid(unsigned g, unsigned, unsigned) {
    if (!g && mode == "partial") { errno = EPERM; return -1; }
    gid = g;
    return 0;
}
}
#ifndef __OpenBSD__
#define __OpenBSD__
#endif
#include "src/fspp/fuse/OpenBSDPrivilege.h"

int main(int, char **argv) {
    using namespace fspp::fuse::openbsd;
    mode = argv[1];
    std::atomic<bool> initialized{false};
    try {
        runMount([&] {
            assert(uid == 0 && gid == 0);
            if (mode == "exception") throw 1;
            if (mode == "initialized") initialized = true;
            errno = EACCES;
            return mode == "success" ? 0 : -1;
        }, initialized);
    } catch (const MountFailure& e) {
        assert(uid == 1001 && gid == 1002);
        failure(e.stage, e.error);
        return 26;
    } catch (int) {
        assert(mode == "exception");
    }
    assert(uid == 1001 && gid == 1002);
}
"""
