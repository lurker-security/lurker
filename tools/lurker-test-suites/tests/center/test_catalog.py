import csv
from dataclasses import replace
from pathlib import Path

import pytest
from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.common.records import read_json
from lurker_lab.suites.frozen import verify_archive
from lurker_lab.suites.planning.inventory import selected_cases
from lurker_lab.suites.qa_planner import prepare_qa
from lurker_test_suites.catalog import Catalog, campaigns, partitions
from lurker_test_suites.site import read_site, round_site
from release_fixture import BUILD, release


@pytest.fixture(scope="module")
def catalog():
    site = read_site(Path(__file__).parents[1] / "fixtures/local-site.toml")
    return Catalog(replace(site, path=Path(__file__).parents[2] / "conf/site.toml"))


def test_default_matrix_has_all_eligible_and_excluded_assignments(catalog):
    rows = catalog.matrix("default")
    actual = {
        host + "/" + row["variant"]: cell["excluded"] for row in rows for host, cell in row["cells"].items()
    }
    expected = {k: r["parameters"].get("not_applicable", "") for k, r in selected_cases(None).items()}
    assert actual == expected and any(actual.values())
    chosen = catalog.select("default", list(HOST_IDS))
    assert {h + "/" + k for h, values in chosen.items() for k in values} == {
        k for k, v in expected.items() if not v
    }
    assert catalog.plan("default", chosen, complete=True) == {"suites": ("cli",)}
    assert catalog.plan("default", chosen, complete=False)["pilot"] == "all"


def test_cells_enforce_platform_campaign_and_exclusions(catalog):
    rows = catalog.matrix("commands")
    excluded = next(row["variant"] for row in rows if row["cells"].get("debian", {}).get("excluded"))
    for matrix in (
        {"debian": [excluded]},
        {"debian": ["B05"]},
        {"debian": ["V01"]},
        {"debian": ["A01", "A01"]},
        {"ubuntu": ["A01"]},
        {"debian": []},
        {},
    ):
        with pytest.raises(ValueError):
            catalog.select("commands", ["debian"], matrix)
    one = catalog.select("commands", ["debian"], {"debian": ["A01"]})
    assert len(one["debian"]) > 1 and all(k.startswith("A01/") for k in one["debian"])
    assert all(
        cell["group"] == "cli-filesystem"
        for row in catalog.matrix("filesystems")
        for cell in row["cells"].values()
    )
    for names in ([], ["unknown"], ["debian", "debian"], "all"):
        with pytest.raises(ValueError):
            catalog.select("default", names)
    with pytest.raises(ValueError, match="campaign"):
        catalog.matrix("desktop")


def test_named_hosts_partition_by_native_target(catalog):
    site = catalog.site
    site = replace(site, hosts=site.hosts | {"box": replace(site.hosts["debian"], ssh="qa-box")})
    matrix = Catalog(site).matrix("files")
    assert all(row["cells"].get("debian") == row["cells"].get("box") for row in matrix)
    assert partitions(site, ["box", "debian", "macos"]) == [["box", "macos"], ["debian"]]


def test_asymmetric_matrix_is_frozen_as_one_pilot(tmp_path, catalog, version):
    site = replace(catalog.site, output_root=tmp_path / "output")
    names = ["debian", "macos"]
    release(site.roots["package_root"], names)
    choices = catalog.select("default", names, {"debian": ["E01"], "macos": ["S01"]})
    site = round_site(site, names)
    with pytest.raises(ValueError, match="eleven"):
        prepare_qa(site, BUILD, version=version)
    archive = prepare_qa(site, BUILD, version=version, **catalog.plan("default", choices, complete=False))
    plan = verify_archive(archive)["plan"]
    assert plan["hosts"] == names
    assert {r["host"] + "/" + r["id"] for r in plan["plan"]} == {
        "debian/B05",
        "debian/E01",
        "debian/B06",
        "macos/B05",
        "macos/S01",
        "macos/B06",
    }
    assert len(read_json(archive / "inventory.json")["selection"]["cases"]) == 2


def test_operator_campaigns_require_supported_groups(tmp_path):
    path = tmp_path / "campaigns.toml"
    for data in ("", "[default]\nlabel='x'\ngroups=['desktop']", "[default]\nlabel='x'\ngroups=[]"):
        path.write_text(data)
        with pytest.raises(ValueError):
            campaigns(tmp_path / "site.toml")
    path.write_text("[default]\nlabel='Storage'\ngroups=['cli-directory','cli-vault']")
    assert campaigns(tmp_path / "site.toml")["default"]["label"] == "Storage"


def test_private_exports_count_each_configured_package_target_once(lab, tmp_path):
    from lurker_lab.suites.cli import main
    from lurker_test_suites.site import edit_host

    site = edit_host(lab, "remove", "debian", {})
    site = edit_host(site, "add", "blue", {"ssh": "blue", "target": "ubuntu", "output_root": "/lab"})
    expected = Catalog(site).matrix("default")
    assert expected and all(row["cells"].keys() == {"ubuntu", "blue"} for row in expected)
    page = tmp_path / "catalog.html"
    options = ["inventory", "--config", str(site.path), "--output", str(page)]
    assert main(options) == 0
    html = page.read_text()
    assert "Site selection" in html and "1 build host" in html and "1 build hosts" not in html
    assert html.count('data-host="ubuntu"') == len(expected)
    assert 'data-host="debian"' not in html
    assert main(options + ["--check"]) == 0
    sheet = tmp_path / "site.csv"
    assert main(["inventory", "--config", str(site.path), "--csv", "--output", str(sheet)]) == 0
    with sheet.open() as stream:
        rows = list(csv.DictReader(stream))
    assert len(rows) == len(expected)
    assert all(row["debian"] == "-" and row["ubuntu"] == "X" for row in rows)
