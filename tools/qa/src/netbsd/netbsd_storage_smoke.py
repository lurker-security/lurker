"""NetBSD acceptance checks for the installed CLI and private helper."""

import re
from uuid import UUID

from lurker_lab.suites.storage.hammer2_data import HAMMER2_UUID
from .netbsd_cgd_chain import CGD_DISKLABEL_MOUNTS, CGD_EXTENT_CHECK_FILESYSTEMS, cgd_mount_names
from .netbsd_zfs_backing import validate_netbsd_cgd_pool_name


def netbsd_backend_matches(profile, *, verification='ffs'):
    if verification not in ('ffs', 'disklabel'):
        return False
    try:
        sidecar = profile["sidecar"]
        facts = sidecar["profile"]
        expected = {"backend": "cgd", "cipher": "aes-xts", "key_bits": 512, "iv_method": "encblkno1",
                    "verification": verification, "kdf": "argon2id", "kdf_version": 19, "iterations": 3,
                    "memory_kib": 262144, "parallelism": 2, "salt_bits": 128}
        return (set(profile) == {"sidecar"} and set(facts) == set(expected) | {"sha256"}
                and re.fullmatch("[a-f0-9]{64}", facts["sha256"]) is not None
                and all(type(facts[name]) is type(value) and facts[name] == value for name, value in expected.items())
                and sidecar["mode"] == 0o100600 and sidecar["inode"] > 0 and 0 < sidecar["size"] <= 4096)
    except (KeyError, TypeError, ValueError):
        return False


def netbsd_chain_matches(chain, claim, boot):
    try:
        source, profile, cgd, mounted = (chain[name] for name in ("source", "profile", "cgd", "mount"))
        backing = cgd["backing"]
        filesystem = claim.get('filesystem', 'ffs')
        disklabel = filesystem in CGD_DISKLABEL_MOUNTS
        if not (chain["system"] == "NetBSD" and chain["boot"] == boot and chain["image"] == claim["image"]
                and source == claim["source"] and profile == claim["profile"]
                and netbsd_backend_matches(profile, verification='disklabel' if disklabel else 'ffs')
                and profile["sidecar"]["uid"] == source["uid"] and profile["sidecar"]["gid"] == source["gid"]
                and profile["sidecar"]["device"] == source["device"] and profile["sidecar"]["inode"] != source["inode"]
                and cgd["path"] == "/dev/" + cgd["unit"] + "d" and cgd["cipher"] == "aes-xts"
                and backing["authority"] == "VNDIOCGET"
                and (backing["source_device"], backing["source_inode"]) == (source["device"], source["inode"])
                and mounted["mountpoint"] == claim["mountpoint"] and mounted["fsid_authority"] == "descriptor"
                and mounted["readonly"] is False):
            return False
        if disklabel:
            facts = chain[filesystem]
            expected_mount = (facts['pool'], 'zfs') if filesystem == 'zfs' else cgd_mount_names(cgd['unit'], filesystem)
            if ({'ffs', *CGD_DISKLABEL_MOUNTS} & chain.keys() != {filesystem}
                    or facts['filesystem'] != filesystem or facts['type'] != filesystem
                    or facts['raw_partition'] != '/dev/r' + cgd['unit'] + 'a'
                    or (mounted['source'], mounted['filesystem']) != expected_mount):
                return False
            if filesystem == 'hammer2':
                return (facts['slice_bytes'] == source['bytes'] - 2048 * 512
                        and all(re.fullmatch(HAMMER2_UUID, facts[key]) is not None
                                and int(facts[key].replace('-', ''), 16) != 0 for key in ('filesystem_id', 'cluster_uuid')))
            if filesystem == 'ext4':
                volume = UUID(facts['filesystem_id'])
                return (facts['within_slice'] is True and facts['slice_bytes'] == source['bytes'] - 2048 * 512
                        and bool(volume.int) and str(volume) == facts['filesystem_id'])
            if filesystem == 'zfs':
                validate_netbsd_cgd_pool_name(facts['pool'])
                guid_fields = (facts['pool_guid'], facts['dataset_guid'])
                return (all(re.fullmatch(r'[1-9][0-9]{0,19}', guid) and int(guid) < 2**64 for guid in guid_fields)
                        and facts['filesystem_id'] == ''.join(f'{int(guid):016x}' for guid in guid_fields)
                        and facts['within_slice'] is True and facts['slice_bytes'] == source['bytes'] - 2048 * 512
                        and type(facts['filesystem_bytes']) is int and 0 < facts['filesystem_bytes'] <= facts['slice_bytes'])
            digits = 16 if filesystem == 'ntfs' else 8
            return ((filesystem not in CGD_EXTENT_CHECK_FILESYSTEMS or facts['within_slice'] is True)
                    and re.fullmatch(rf'[a-f0-9]{{{digits}}}', facts['filesystem_id']) is not None
                    and int(facts['filesystem_id'], 16) != 0)
        ffs = chain['ffs']
        version, offset = {"ffs": ("ufs2", 65536), "ufs1": ("ufs1", 8192)}[filesystem]
        return (not CGD_DISKLABEL_MOUNTS.keys() & chain.keys()
                and ffs["filesystem"] == version and ffs["superblock_offset"] == offset
                and re.fullmatch(r"[a-f0-9]{1,8}:[a-f0-9]{1,8}", ffs["filesystem_id"]) is not None
                and mounted["source"] == cgd["path"] and mounted["filesystem"] == "ffs" and chain["wapbl"] is True)
    except (KeyError, TypeError, ValueError):
        return False


def netbsd_storage_smoke(case, inputs, identity, state, archive, owner):
    from lurker_lab.suites.storage.storage_smoke import installed_storage_smoke
    if identity.system != "NetBSD":
        raise ValueError("NetBSD installed storage requires its assigned native host")
    if case.recipe["id"] in {"N03", "N04"}:
        from .netbsd_ntfs_case import netbsd_ntfs_case
        return netbsd_ntfs_case(case, inputs, identity, state, archive, owner)
    return installed_storage_smoke(case, inputs, identity, state, archive, owner)
