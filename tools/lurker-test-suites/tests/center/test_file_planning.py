import tarfile
from dataclasses import replace
from pathlib import Path

import pytest
from lurker_lab.common.inventory import load_site
from lurker_lab.common.packages import SUFFIX
from lurker_lab.common.records import read_json, sha256_file
from lurker_lab.suites.frozen import verify_archive
from lurker_lab.suites.inputs_transfer import pack_inputs
from lurker_lab.suites.qa_planner import prepare_qa
from release_fixture import BUILD


def test_files_work_without_a_published_release_and_never_enter_the_shared_transfer(lab, version, tmp_path):
    chosen = {}
    for host in lab.hosts:
        path = tmp_path / host / "same name.deb"
        path.parent.mkdir()
        path.write_bytes(("private package for " + host).encode())
        chosen[host] = path
    root = prepare_qa(lab, None, version=version, pilot="all", suites=("cli-options",), build_files=chosen)
    assert root.parent.name == "pilots"
    inventory = read_json(root / "inventory.json")
    assert inventory["build"] is None and inventory["origins"] == {}
    assert inventory["build_files"] == ["debian", "ubuntu"]
    assert str(tmp_path) not in str(inventory["build_files"])
    packages = read_json(root / "packages.json")
    for host, path in chosen.items():
        snapshot = root / "manual" / packages[host]["path"]
        assert sha256_file(snapshot) == packages[host]["sha256"] == sha256_file(path)
        path.unlink()
    assert not list(lab.roots["package_root"].glob("*/.using-*"))
    pack_inputs(root, tmp_path / "shared.tar.gz")
    with tarfile.open(tmp_path / "shared.tar.gz") as archive:
        assert not any("manual/" in name or name.endswith(".deb") for name in archive.getnames())
    assert verify_archive(root)["presentation"]["kind"] == "pilot"


def test_mix_manual_and_published_hosts_with_only_the_release_in_use_pinned(lab, version, tmp_path):
    release = lab.roots["package_root"] / BUILD
    (release / "debian/fixture.deb").unlink()
    package = tmp_path / "manual.deb"
    package.write_bytes(b"debian-new")
    root = prepare_qa(
        lab, BUILD, version=version, pilot="all", suites=("cli-options",), build_files={"debian": package}
    )
    inventory = read_json(root / "inventory.json")
    assert inventory["origins"] == {"ubuntu": BUILD}
    assert inventory["build"] == BUILD
    assert inventory["build_files"] == ["debian"]
    assert (release / (".using-" + root.name)).is_file()
    packages = read_json(root / "packages.json")
    assert packages["debian"]["sha256"] == sha256_file(package)
    assert packages["ubuntu"]["sha256"] == sha256_file(release / "ubuntu/fixture.deb")


def test_files_do_not_create_a_full_qualification_or_manufacture_origins(version, tmp_path):
    site = load_site(Path(__file__).parents[2] / "tests/fixtures/local-site.toml", package_qa=True)
    site = replace(site, output_root=tmp_path / "lab")
    files = {}
    for host in site.hosts:
        path = tmp_path / (host + SUFFIX[host])
        path.write_bytes(host.encode())
        files[host] = path
    root = prepare_qa(site, None, version=version, build_files=files)
    frozen = verify_archive(root)
    assert frozen["presentation"]["kind"] == "pilot"
    assert frozen["presentation"]["product_commit"] is None
    assert not site.roots["package_root"].exists()
    assert len(read_json(root / "packages.json")) == 11


def test_file_selection_never_falls_back_on_error(lab, version, tmp_path):
    options = {"version": version, "pilot": "all", "suites": ("cli-options",)}
    with pytest.raises(ValueError, match="ubuntu"):
        prepare_qa(lab, None, **options, build_files={"debian": tmp_path / "one.deb"})
    with pytest.raises(ValueError, match="selected targets"):
        prepare_qa(lab, BUILD, **options, build_files={"fedora": tmp_path / "other.rpm"})
    with pytest.raises(ValueError, match="ending in .deb"):
        prepare_qa(lab, BUILD, **options, build_files={"ubuntu": tmp_path / "wrong.rpm"})
    assert not list(lab.roots["package_root"].glob("*/.using-*"))
    assert not list(lab.roots["test_root"].glob("pilots/pilot-*"))
