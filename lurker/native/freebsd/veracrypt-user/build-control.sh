#!/bin/sh
# SPDX-License-Identifier: MIT
# Native development control only. No installation or invocation of storage tools.
set -efu
umask 077
[ "$#" = 1 ] && [ "$(uname -sm)" = "FreeBSD amd64" ] && [ "$(id -u)" != 0 ] || exit 1
[ "$(stat -f '%u:%Lp' .)" = "$(id -u):700" ] || exit 1
here=$(CDPATH='' cd "$(dirname "$0")" && pwd -P)
work=$(mktemp -d "$PWD/vc-control.XXXXXXXX")
export TMPDIR="$work"
cp "$1" "$work/source.tar.gz"
cp "$here"/descriptor.patch "$here"/sector-file.hpp "$here"/control.cpp "$here"/fuse-file.hpp "$work"
cd "$work"
# Same source and archive digest as tools/build/backends/build-bsd-backends.py.
[ "$(sha256 -q source.tar.gz)" = 1bf27ae89671943fbd2ff0cc63e9c727951a774a5c6c3cb26e058bdea0ca39d1 ]
[ "$(sha256 -q descriptor.patch)" = b5e0d6ea56e1208f8017f8249590e830e8b9db545b1292daa67f678065b711af ]
mkdir source
tar -xzf source.tar.gz --strip-components 1 -C source
patch -d source -p1 --batch -F 0 < descriptor.patch
flags='-fstack-protector-strong -fPIE -ffunction-sections -fdata-sections'
gmake -C source/src -j2 NOGUI=1 'PROJ_DIRS=Platform Volume' \
    "TC_EXTRA_CFLAGS=$flags" "TC_EXTRA_CXXFLAGS=$flags"
pkg-config --modversion fuse libpcsclite
# Split the fixed compiler flags and pkg-config output into arguments with globbing disabled.
# shellcheck disable=SC2086,SC2046
c++ -std=c++17 -Wall -Wextra -Werror -O2 -fno-strict-aliasing $flags \
    -DTC_NO_GUI -DTC_UNIX -DTC_BSD -DTC_FREEBSD -DTC_ARCH_X64 -DARGON2_NO_THREADS \
    -isystem source/src -isystem source/src/Crypto -isystem source/src/Crypto/Argon2/include \
    -isystem source/src/PKCS11 $(pkg-config --cflags fuse libpcsclite) \
    control.cpp source/src/Volume/Volume.a source/src/Platform/Platform.a \
    -o control -pie -pthread -Wl,--gc-sections,-z,now,-z,relro $(pkg-config --libs fuse)
ldd control | grep 'libfuse\.so\.2 => /usr/local/lib/libfuse\.so\.2 '
readelf -d control | grep BIND_NOW
readelf -l control | grep GNU_RELRO
sha256 source.tar.gz descriptor.patch sector-file.hpp fuse-file.hpp control.cpp control
printf '%s\n' "$work"
