# Native host profiles


| Target | Bootstrap and native install | Required profile checks |
| --- | --- | --- |
| archlinux | pacman, then pacman package install | Matching kernel headers, write-enabled UFS, FUSE2/FUSE3 and Fontconfig fonts |
| debian, ubuntu | APT, then local DEB install | dpkg-deb, matching kernel modules, corrected UFS2 driver and X11/Wayland dependencies |
| fedora | DNF, then local RPM install | rpmbuild, matching kernel-devel, filesystem drivers and user FUSE |
| opensuse | Zypper, then local RPM install | Leap package identity, rpmbuild, UFS module configuration and native UFS2 driver |
| gentoo | Portage, then merge the local repository package | Verified distfile, package keywords, USE flags and running kernel configuration |
| freebsd | pkg, then native package add | GEOM, GELI, PEFS module, FUSE, marker5 guardian and correct 512-byte provider support |
| netbsd | pkgin or pkg_add, then native package add | CGD, WAPBL, ReFUSE/puffs permissions and the corrected native libraries |
| openbsd | pkg_add | bioctl, vnconfig, two independent mirror members, native readers and trusted CryFS |
| dragonflybsd | pkg, then native package add | Native cryptsetup, dmsetup, HAMMER2, stock FUSE, Go adapters and private tcplay |
| macos | Xcode command line tools and Homebrew, then app copy from DMG | Native arm64 tools, external macFUSE, FUSE-T FSKit, guardian and graphical login session |

Use the existing Unix, BSD and DMG builders with exact source and staging hashes.
For the Mac DMG, select `--folder-backends gocryptfs cryfs cryptomator`.
For Linux, run the two private VeraCrypt transport components against the separate host filesystem driver.
For DragonFly and OpenBSD, use the supported system Rust toolchain. Honor site tool paths on every target.
Test each optional tool's actual operation. A matching executable name or version string alone is insufficient.
