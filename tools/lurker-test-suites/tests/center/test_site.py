import shutil
from pathlib import Path

import pytest
from lurker_lab.common.inventory import load_site
from lurker_test_suites.site import edit_host, hosts, initialize, read_site, round_site


def test_empty_site_round_trip_and_shared_platforms(tmp_path):
    path = tmp_path / "conf/site.toml"
    site = initialize(path, tmp_path / "lab", 2)
    assert read_site(path) == site and not site.hosts
    assert path.stat().st_mode & 0o777 == 0o600
    with pytest.raises(FileExistsError):
        initialize(path, tmp_path)
    with pytest.raises(ValueError, match="exactly"):
        load_site(path, package_qa=True)
    data = {"ssh": "qa@lab-a", "output_root": "/var/tmp/lab", "target": "debian"}
    site = edit_host(site, "add", "box-a", data)
    assert hosts(site) == [dict(id="box-a", platform="Debian", test_in_home=False, **data)]
    site = edit_host(site, "add", "debian", dict(data, ssh="lab-b"))
    with pytest.raises(ValueError, match="distinct"):
        round_site(site, ["box-a", "debian"])
    assert round_site(site, ["box-a"]).hosts["debian"].ssh == "qa@lab-a"
    site = edit_host(site, "edit", "box-a", {"ssh": "ci", "test_in_home": True})
    assert read_site(path).hosts["box-a"].test_in_home
    for name in ("debian", "box-a"):
        site = edit_host(site, "remove", name, {})
    assert not read_site(path).hosts


def test_edit_preserves_setup_fields_and_comments(tmp_path):
    path = tmp_path / "site.toml"
    shutil.copyfile(Path(__file__).parents[2] / "tests/fixtures/local-site.toml", path)
    original = read_site(path)
    updated = edit_host(original, "edit", "macos", {"ssh": "mac-2"})
    assert updated.hosts["macos"].tools == original.hosts["macos"].tools
    assert "# Set allow_reboot" in path.read_text()
    assert load_site(path, package_qa=True) == updated
    with pytest.raises(ValueError, match="changed"):
        edit_host(original, "remove", "ubuntu", {})
    assert read_site(path) == updated


@pytest.mark.parametrize(
    "name,fields",
    [
        ("-o", {}),
        ("../invalid", {}),
        ("all", {}),
        ("macos", {"target": "debian"}),
        ("test", {"target": "unknown"}),
        ("debian", {"ssh": "-ProxyCommand=example"}),
        ("debian", {"ssh": "bad\nhost"}),
        ("debian", {"ssh": "same"}),
        ("debian", {"output_root": "~/../tmp"}),
        ("debian", {"devices": []}),
        ("debian", {"test_in_home": 1}),
        ("ubuntu", {}),
    ],
)
def test_invalid_edits_are_atomic(tmp_path, name, fields):
    path = tmp_path / "site.toml"
    site = initialize(path, tmp_path / "out")
    site = edit_host(site, "add", "ubuntu", {"ssh": "same", "output_root": "/lab"})
    raw = path.read_bytes()
    with pytest.raises(ValueError):
        edit_host(site, "add", name, {"ssh": "valid", "output_root": "/lab", **fields})
    assert path.read_bytes() == raw


def test_refuse_site_link(tmp_path):
    path = tmp_path / "site.toml"
    initialize(path, tmp_path / "data")
    link = tmp_path / "link"
    link.symlink_to(path)
    with pytest.raises(ValueError, match="links"):
        read_site(link)
