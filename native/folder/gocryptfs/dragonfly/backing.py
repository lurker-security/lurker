#!/usr/bin/env python3
"""Check the capacity reported by a directory vault on a prepared plain scratch filesystem."""

import argparse
import json
import os
from pathlib import Path


def backing_capacity(source, target):
    backing, mounted = map(os.statvfs, (source, target))
    page = os.sysconf('SC_PAGE_SIZE')
    evidence = dict(source_bytes=backing.f_blocks * backing.f_frsize,
                    mount_bytes=mounted.f_blocks * mounted.f_frsize,
                    source_fragment=backing.f_frsize, mount_fragment=mounted.f_frsize)
    valid = (mounted.f_frsize == page and mounted.f_bsize == page
             and 0 <= evidence['source_bytes'] - evidence['mount_bytes'] < page)
    return evidence, valid


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="Ciphertext directory on the plain filesystem")
    parser.add_argument("target", type=Path, help="Mounted plaintext view of the same vault")
    args = parser.parse_args()
    if not args.source.is_dir() or not args.target.is_mount():
        parser.error("Supply the owned source directory and a live vault mount")
    evidence, valid = backing_capacity(args.source, args.target)
    print(json.dumps(evidence))
    return 0 if valid else 1


if __name__ == "__main__":
    raise SystemExit(main())
