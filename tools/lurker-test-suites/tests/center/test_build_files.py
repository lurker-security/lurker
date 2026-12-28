import hashlib
import os

import pytest
from lurker_lab.common.packages import SUFFIX, target
from lurker_lab.suites.build_files import check_name, open_package, snapshot


@pytest.mark.parametrize("host", SUFFIX)
def test_snapshot_records_only_observed_metadata_and_keeps_a_private_copy(tmp_path, host):
    package = tmp_path / ("Lurker test = 1" + SUFFIX[host])
    data = b"sample" * 200000
    package.write_bytes(data)
    record = snapshot(host, package, tmp_path / "manual")
    package.write_bytes(b"replaced")
    assert record == target(host) | {
        "path": f"{host}/{package.name}",
        "bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "version": None,
        "product_commit": None,
    }
    saved = tmp_path / "manual" / record["path"]
    assert saved.read_bytes() == data
    assert saved.stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize("name", ["../one.deb", "a\\b.deb", "/home/test.deb", ".deb", "a.deb\n", "wrong.rpm"])
def test_only_one_native_filename(name):
    with pytest.raises(ValueError, match="debian"):
        check_name("debian", name)


def test_refuse_empty_linked_special_or_changing_files(tmp_path):
    package = tmp_path / "candidate.deb"
    package.touch()
    link = tmp_path / "alias.deb"
    link.symlink_to(package)
    folder = tmp_path / "folder.deb"
    folder.mkdir()
    pipe = tmp_path / "pipe.deb"
    os.mkfifo(pipe)
    for item in (package, link, folder, pipe):
        with pytest.raises(ValueError, match="regular package"):
            snapshot("debian", item, tmp_path / "manual")
    package.write_bytes(b"first")
    twin = tmp_path / "twin.deb"
    twin.hardlink_to(package)
    with pytest.raises(ValueError, match="without links"):
        snapshot("debian", twin, tmp_path / "manual")
    twin.unlink()
    with pytest.raises(ValueError, match="changed"), open_package("debian", package) as (stream, size):
        assert len(stream.read()) == size
        replacement = tmp_path / "other"
        replacement.write_bytes(b"newer")
        replacement.replace(package)
