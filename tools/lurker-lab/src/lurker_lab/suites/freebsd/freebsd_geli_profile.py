"""Read fresh FreeBSD GELI profiles without returning private metadata."""


def freebsd_geli_image_bytes(filesystem):
    return 4 * 1024**3 if filesystem == 'btrfs' else 512 * 1024**2


def decode_geli_smoke_profile(packet, source_bytes, *, sector_size=4096, expected_bytes=536870912,
                              credential='passphrase'):
    import hashlib
    import hmac
    import struct
    # FreeBSD's packed version7 layout and native checksum range:
    # https://github.com/freebsd/freebsd-src/blob/releng/15.1/sys/geom/eli/g_eli.h
    if sector_size is not None and (type(sector_size) is not int or sector_size not in (512, 4096)):
        raise ValueError('GELI profile requires an expected encrypted sector size of 512 or 4096 bytes')
    if (type(packet) is not bytes or len(packet) != 512 or type(source_bytes) is not int
            or type(expected_bytes) is not int or expected_bytes not in (536870912, 4294967296)
            or source_bytes != expected_bytes):
        raise ValueError('GELI profile requires the fixed smoke image and final 512-byte provider sector')
    if packet[:16] != b'GEOM::ELI\0\0\0\0\0\0\0' or struct.unpack_from('<I', packet, 16)[0] != 7:
        raise ValueError('GELI profile has a different native format or metadata version')
    if credential not in ('passphrase', 'keyfile'):
        raise ValueError('GELI profile requires a fixed credential kind')
    flags, algorithm, key_bits, authentication = struct.unpack_from('<IHHH', packet, 20)
    provider_bytes, sector_bytes, keys, iterations = struct.unpack_from('<QIBi', packet, 30)
    matching_sector = sector_bytes in (512, 4096) if sector_size is None else sector_bytes == sector_size
    # Native eli_init leaves the iteration field at -1 with -P and a keyfile.
    # https://raw.githubusercontent.com/freebsd/freebsd-src/refs/heads/releng/15.1/lib/geom/eli/geom_eli.c
    expected_iterations = 600000 if credential == 'passphrase' else -1
    # Native eli_init enables AUTORESIZE unless its caller supplies -R.
    # https://github.com/freebsd/freebsd-src/blob/releng/15.1/lib/geom/eli/geom_eli.c
    if (flags != 0x200 or algorithm != 22 or key_bits != 256 or authentication != 0
            or provider_bytes != source_bytes or not matching_sector or keys != 1 or iterations != expected_iterations):
        raise ValueError('GELI profile differs from the fixed AES-XTS credential policy')
    if not any(packet[47:111]) or not any(packet[111:303]) or packet[511] != 0:
        raise ValueError('GELI private metadata or provider-sector padding is invalid')
    if not hmac.compare_digest(hashlib.md5(packet[:495], usedforsecurity=False).digest(), packet[495:511]):
        raise ValueError('GELI native metadata checksum does not match')
    # Keep the salt, encrypted master keys, and checksum in memory only.
    return {'format': 'geli', 'version': 7, 'flags': flags, 'autoresize': True,
            'cipher': 'aes-xts', 'key_bits': 256, 'sector_bytes': sector_bytes,
            'provider_bytes': source_bytes, 'metadata_sector_bytes': 512, 'keyslots': 1,
            'kdf': 'pbkdf2' if credential == 'passphrase' else 'keyfile',
            'iterations': iterations, 'checksum_algorithm': 'md5', 'metadata_checksum_valid': True,
            'invocation_policy_proven': False}


def read_geli_smoke_profile(descriptor, *, sector_size=4096, expected_bytes=536870912, credential='passphrase'):
    import fcntl
    import os
    import stat
    if type(descriptor) is not int or descriptor < 0 or fcntl.fcntl(descriptor, fcntl.F_GETFL) & os.O_ACCMODE != os.O_RDONLY:
        raise ValueError('GELI profile requires an original read-only file descriptor')
    before = os.fstat(descriptor)
    if (type(expected_bytes) is not int or expected_bytes not in (536870912, 4294967296)
            or not stat.S_ISREG(before.st_mode) or before.st_size != expected_bytes or before.st_nlink != 1):
        raise ValueError('GELI profile requires the held fixed-size single-link regular smoke image')
    packet = os.pread(descriptor, 512, before.st_size - 512)
    profile = decode_geli_smoke_profile(packet, before.st_size, sector_size=sector_size,
                                        expected_bytes=expected_bytes, credential=credential)
    fields = lambda info: (info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode, info.st_nlink, info.st_size)
    if fields(os.fstat(descriptor)) != fields(before) or os.pread(descriptor, 512, before.st_size - 512) != packet:
        raise ValueError('GELI source identity or metadata changed during read-only observation')
    return profile
