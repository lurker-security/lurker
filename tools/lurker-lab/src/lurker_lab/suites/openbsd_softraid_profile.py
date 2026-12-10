"""Decode public encryption fields from OpenBSD softraid metadata version 6."""


def decode_softraid_profile(packet, backend):
    import hashlib
    import struct

    # OpenBSD sys/dev/softraidvar.h defines the packed amd64 format. The
    # native metadata follows 16 sectors and begins with an invariant record.
    if type(packet) is not bytes or len(packet) != 4096 or backend not in {'softraid', 'raid1c'}:
        raise ValueError('Softraid profile requires a bounded native metadata read')
    magic, version = struct.unpack_from('<QI', packet)
    members, index, options, sector, _, level = struct.unpack_from('<6I', packet, 32)
    expected_level, expected_members = (67, 1) if backend == 'softraid' else (28, 2)
    uuid = packet[16:32]
    if (magic != 0x4d4152436372616d or version != 6 or (level, members, options, sector) !=
            (expected_level, expected_members, 1, 512) or not 0 <= index < members or not any(uuid)
            or hashlib.md5(packet[:96], usedforsecurity=False).digest() != packet[96:112]):
        raise ValueError('Softraid invariant metadata differs from the assigned fresh volume')

    # sr_metadata is 168 bytes and each sr_meta_chunk is 92 bytes. The
    # crypto record has a 24-byte header and an opaque key and KDF area.
    start = 168 + 92 * members
    kind, size = struct.unpack_from('<II', packet, start)
    if (kind, size) != (1, 2480):
        raise ValueError('Softraid native crypto record is missing')
    option = packet[start:start + size]
    if hashlib.md5(option[:8] + bytes(16) + option[24:], usedforsecurity=False).digest() != option[8:24]:
        raise ValueError('Softraid crypto metadata checksum differs')
    algorithm, flags, masking = struct.unpack_from('<III', option, 24)
    hint_bytes, kdf, rounds = struct.unpack_from('<III', option, 2152)
    key_check, = struct.unpack_from('<I', option, 2408)
    if ((algorithm, flags, masking, hint_bytes, kdf, key_check) != (2, 3, 1, 140, 3, 1)
            or rounds < 16 or not any(option[2164:2292])):
        raise ValueError('Softraid native cipher or password derivation differs from the fresh profile')
    return {'format': backend, 'version': version, 'volume_uuid': uuid.hex(), 'member_count': members,
            'member_index': index, 'sector_bytes': sector, 'cipher': 'aes-xts', 'key_bits': 512,
            'masking_cipher': 'aes-256-ecb', 'key_check': 'hmac-sha1', 'kdf': 'bcrypt-pbkdf',
            'kdf_rounds': rounds, 'salt_bytes': 128}
