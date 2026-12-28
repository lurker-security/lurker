"""Setup fingerprints and reads the pinned product, including pre-move releases."""

import json
import subprocess

import pytest

from lurker_env.common.dependencies import DIRECTORY, inputs
from lurker_env.common.recipes.linux_filesystem import RECIPE
from lurker_env.environment import freebsd_guardian, linux_filesystem
from lurker_env.environment.build_inputs import fingerprint


@pytest.mark.parametrize("legacy", [False, True])
def test_previous_product_builders_and_manifests_stay_together(tmp_path, legacy):
    common = "tools/common/src/lurker_lab/common"
    builders = "tools/environment/" + ("scripts" if legacy else "src/builders")
    helpers = "tools/common/scripts" if legacy else common
    (tmp_path / builders).mkdir(parents=True)
    linux = linux_filesystem.checkout_recipe(tmp_path)
    guardian = freebsd_guardian.checkout_recipe(tmp_path)
    assert linux == (
        f"{builders}/build-host-filesystem.py",
        f"{helpers}/linux_sources.py",
        f"{common}/dependencies/linux-filesystem.json",
        *RECIPE[3:],
    )
    assert guardian[:2] == [
        f"{builders}/build-freebsd-lkl.py",
        f"{common}/dependencies/freebsd-guardian.json",
    ]
    for name in (*linux, *guardian):
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"fixture": name}) if path.suffix == ".json" else "pinned")
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "add", "."], check=True)
    for recipe in (linux, guardian):
        _, record = fingerprint(tmp_path, recipe, {})
        assert set(record["files"]) == set(recipe)
    assert inputs("linux-filesystem", tmp_path)["fixture"] == linux[2]
    assert freebsd_guardian.release_inputs(tmp_path)["fixture"] == guardian[1]


def test_current_checkout_never_fills_a_missing_manifest_with_lab_data(tmp_path):
    (tmp_path / "tools/environment/src/builders").mkdir(parents=True)
    old = tmp_path / "tools/common/src/lurker_lab/common/dependencies/linux-filesystem.json"
    old.parent.mkdir(parents=True)
    old.write_text("{}")
    (tmp_path / DIRECTORY).mkdir(parents=True)
    assert linux_filesystem.checkout_recipe(tmp_path) == RECIPE
    assert freebsd_guardian.checkout_recipe(tmp_path)[1] == f"{DIRECTORY}/freebsd-guardian.json"
    with pytest.raises(FileNotFoundError):
        inputs("linux-filesystem", tmp_path)
