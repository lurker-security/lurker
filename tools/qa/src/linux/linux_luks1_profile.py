"""Read native LUKS1 fixture profiles without exporting private metadata."""


def decode_luks1_profile(header, source_bytes, cipher, *, system='Linux', source_kind='file'):
    import struct
    import uuid

    digest = {'Linux': 'sha512', 'DragonFly': 'sha256'}.get(system)
    if (digest is None or cipher not in ('aes', 'serpent', 'twofish') or type(header) is not bytes or len(header) != 592
            or type(source_bytes) is not int or header[:8] != b'LUKS\xba\xbe\x00\x01'):
        raise ValueError('LUKS1 metadata requires its fresh native profile')
    if source_kind == 'file':
        size_matches = source_bytes == 536870912
    else:
        size_matches = (source_kind == 'partition' and system == 'DragonFly'
                        and 536870912 <= source_bytes < 1 << 63 and source_bytes % 512 == 0)
    if not size_matches:
        raise ValueError('LUKS1 metadata source extent differs from the case')

    def text(start, stop, *, allow_padding=False):
        name, terminator, padding = header[start:stop].partition(b'\0')
        if not terminator or (not allow_padding and any(padding)):
            raise ValueError('LUKS1 profile string is not canonically terminated')
        try:
            return name.decode('ascii', 'strict')
        except UnicodeError:
            raise ValueError('LUKS1 profile string is not ASCII') from None

    mode, digest_hash = text(40, 72), text(72, 104)
    payload_sector, key_bytes = struct.unpack_from('>II', header, 104)
    payload_offset = 512 * payload_sector
    if source_kind == 'partition' and payload_offset > 16 * 1024**2:
        raise ValueError('DragonFly LUKS1 metadata exceeds the native partition limit')
    digest_iterations = struct.unpack_from('>I', header, 164)[0]
    # DragonFly's installed cryptsetup leaves native bytes after the UUID NUL.
    identifier = text(168, 208, allow_padding=system == 'DragonFly')
    try:
        parsed = uuid.UUID(identifier)
    except ValueError:
        raise ValueError('LUKS1 profile lacks its canonical UUID') from None
    if (str(parsed) != identifier or not parsed.int or text(8, 40) != cipher or mode != 'xts-plain64'
            or digest_hash != digest or key_bytes != 64 or not 4096 <= payload_offset < source_bytes
            or digest_iterations < 1000 or not any(header[112:132]) or not any(header[132:164])):
        raise ValueError('LUKS1 payload cipher, volume key or digest profile differs')

    # The fresh container has one populated slot. The header stores sectors of
    # 512 bytes and the anti-forensic stripe count for the encrypted key extent.
    active, iterations = struct.unpack_from('>II', header, 208)
    key_start, stripes = struct.unpack_from('>II', header, 248)
    if (active != 0x00AC71F3 or iterations < 1000 or not any(header[216:248]) or stripes != 4000
            or key_start < 2 or key_start * 512 + key_bytes * stripes > payload_offset
            or any(struct.unpack_from('>I', header, offset)[0] != 0x0000DEAD for offset in range(256, 592, 48))):
        raise ValueError('LUKS1 fresh slot count, PBKDF2 cost or key extent differs')

    return {'format': 'luks1', 'cipher': f'{cipher}-{mode}', 'key_bits': key_bytes * 8, 'sector_bytes': 512,
            'payload_offset': payload_offset, 'payload_bytes': source_bytes - payload_offset,
            'keyslots': 1, 'kdf': 'pbkdf2', 'kdf_hash': digest_hash, 'pbkdf2_iterations': iterations,
            'uuid': identifier, 'invocation_policy_proven': False}


def read_luks1_profile(descriptor, *, cipher, system='Linux', live_payload=False):
    import os
    import stat

    before = os.fstat(descriptor)
    if not stat.S_ISREG(before.st_mode):
        raise ValueError('LUKS1 profile requires its held regular image')
    header = os.pread(descriptor, 592, 0)
    profile = decode_luks1_profile(header, before.st_size, cipher, system=system)
    if os.pread(descriptor, 592, 0) != header:
        raise ValueError('LUKS1 metadata changed during its read')
    after = os.fstat(descriptor)

    def identity(info):
        # A mounted filesystem can flush payload writes between the two header reads.
        times = () if live_payload else (info.st_mtime_ns, info.st_ctime_ns)
        return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
                info.st_size, info.st_nlink, times)

    if identity(before) != identity(after):
        raise ValueError('LUKS1 image changed during its profile observation')
    return profile
