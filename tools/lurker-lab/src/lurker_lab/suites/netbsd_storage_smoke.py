"""NetBSD acceptance checks for the installed CLI and private helper."""

import re


def netbsd_backend_matches(profile):
    try:
        sidecar = profile["sidecar"]
        facts = sidecar["profile"]
        expected = {"backend": "cgd", "cipher": "aes-xts", "key_bits": 512, "iv_method": "encblkno1",
                    "verification": "ffs", "kdf": "argon2id", "kdf_version": 19, "iterations": 3,
                    "memory_kib": 262144, "parallelism": 2, "salt_bits": 128}
        return (set(profile) == {"sidecar"} and set(facts) == set(expected) | {"sha256"}
                and re.fullmatch("[a-f0-9]{64}", facts["sha256"]) is not None
                and all(type(facts[name]) is type(value) and facts[name] == value for name, value in expected.items())
                and sidecar["mode"] == 0o100600 and sidecar["inode"] > 0 and 0 < sidecar["size"] <= 4096)
    except (KeyError, TypeError, ValueError):
        return False


def netbsd_chain_matches(chain, claim, boot):
    try:
        source, profile, cgd, ffs, mounted = (chain[name] for name in ("source", "profile", "cgd", "ffs", "mount"))
        backing = cgd["backing"]
        filesystem, offset = {"ffs": ("ufs2", 65536), "ufs1": ("ufs1", 8192)}[claim.get("filesystem", "ffs")]
        return (chain["system"] == "NetBSD" and chain["boot"] == boot and chain["image"] == claim["image"]
                and source == claim["source"] and profile == claim["profile"]
                and netbsd_backend_matches(profile)
                and profile["sidecar"]["uid"] == source["uid"] and profile["sidecar"]["gid"] == source["gid"]
                and profile["sidecar"]["device"] == source["device"] and profile["sidecar"]["inode"] != source["inode"]
                and cgd["path"] == "/dev/" + cgd["unit"] + "d" and cgd["cipher"] == "aes-xts"
                and backing["authority"] == "VNDIOCGET"
                and (backing["source_device"], backing["source_inode"]) == (source["device"], source["inode"])
                and ffs["filesystem"] == filesystem and ffs["superblock_offset"] == offset
                and re.fullmatch(r"[a-f0-9]{1,8}:[a-f0-9]{1,8}", ffs["filesystem_id"]) is not None
                and mounted["source"] == cgd["path"] and mounted["filesystem"] == "ffs"
                and mounted["mountpoint"] == claim["mountpoint"] and mounted["fsid_authority"] == "descriptor"
                and mounted["readonly"] is False and chain["wapbl"] is True)
    except (KeyError, TypeError, ValueError):
        return False


def netbsd_storage_smoke(case, inputs, identity, state, archive, owner):
    from .storage_smoke import installed_storage_smoke
    if identity.system != "NetBSD":
        raise ValueError("NetBSD installed storage requires its assigned native host")
    if case.recipe["id"] in {"N03", "N04"}:
        from .netbsd_ntfs_case import netbsd_ntfs_case
        return netbsd_ntfs_case(case, inputs, identity, state, archive, owner)
    return installed_storage_smoke(case, inputs, identity, state, archive, owner)
