from pathlib import Path

import lurker_lab
import pytest
from lurker_lab.common.records import sha256_file
from lurker_lab.common.source import local_files
from lurker_lab.suites.qa_planner import prepare_qa
from lurker_test_suites.catalog import Catalog
from lurker_test_suites.history import Run
from lurker_test_suites.site import edit_host, initialize
from release_fixture import BUILD, release


@pytest.fixture
def lab(tmp_path):
    site = initialize(tmp_path / "conf/site.toml", tmp_path / "lab", 2)
    for name in ("debian", "ubuntu"):
        site = edit_host(site, "add", name, {"ssh": "qa-" + name, "output_root": "/lab"})
    release(site.roots["package_root"], list(site.hosts))
    return site


@pytest.fixture(scope="session")
def version():
    inventory = {name: sha256_file(path) for name, path in local_files(Path(lurker_lab.__file__).parent)}
    return {"schema": 1, "commit": "a" * 40, "tree": "b" * 40, "files": inventory}


@pytest.fixture
def run(lab, version):
    catalog = Catalog(lab)
    names = list(lab.hosts)
    selected = catalog.select("default", names, {key: ["S01"] for key in names})
    root = prepare_qa(lab, BUILD, version=version, **catalog.plan("default", selected, complete=False))
    run = Run(lab, root.name)
    run.register(lab, names, "default", "Default", selected)
    return run
