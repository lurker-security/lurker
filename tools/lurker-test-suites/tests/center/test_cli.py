import json
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest
from lurker_lab.suites.cli import main
from release_fixture import BUILD


def test_cli_from_another_directory(tmp_path):
    launcher = Path(__file__).resolve().parents[2] / "lurker_test.py"
    config = tmp_path / "conf/site.toml"

    def call(command, *options):
        result = subprocess.run(
            [sys.executable, str(launcher), command, "--config", str(config), *options],
            cwd=tmp_path,
            capture_output=True,
            text=True,
            check=True,
        )
        return json.loads(result.stdout)

    assert call("init", "--output-root", str(tmp_path / "lab"))["config"] == str(config)
    assert call("hosts") == []
    assert (
        call("hosts", "add", "work-box", "--target", "debian", "--ssh", "host", "--output-root", "/lab")[0][
            "target"
        ]
        == "debian"
    )
    assert call("hosts", "edit", "work-box", "--test-in-home")[0]["test_in_home"]
    assert "default" in call("campaigns")
    assert call("jobs") == call("builds") == []
    assert all(
        row["cells"]["work-box"]["group"] == "cli-file" for row in call("matrix", "--campaign", "files")
    )
    assert call("hosts", "remove", "work-box") == []


def test_cli_exact_selection_and_conflict(lab, capsys):
    options = ["run", "--config", str(lab.path), "--build", BUILD]
    with patch("lurker_test_suites.center.Center.submit", return_value=[]) as submit:
        assert main(options + ["--cell", "ubuntu/A01/a/b", "--cell", "debian/S01"]) == 0
        assert submit.call_args.args[2:4] == (
            ["ubuntu", "debian"],
            {"ubuntu": ["A01/a/b"], "debian": ["S01"]},
        )
        assert main(options + ["--campaign", "files", "--case", "E01", "--host", "all"]) == 0
        assert submit.call_args.args[1:4] == (
            "files",
            ["debian", "ubuntu"],
            {"debian": ["E01"], "ubuntu": ["E01"]},
        )
        assert main(options + ["--cell", "no-slash"]) == 64
        with pytest.raises(SystemExit):
            main(options + ["--cell", "ubuntu/A01", "--case", "S01"])
    assert "HOST/CASE" in capsys.readouterr().err


def test_cli_control_and_inspect(lab, run, capsys):
    def call(action, *args):
        assert main([action, "--config", str(lab.path), *args]) == 0
        return json.loads(capsys.readouterr().out)

    first = run.id + ".debian"
    assert call("job", first)["actions"] == ["collect", "abort"]
    assert call("job", first)["round_hosts"] == ["debian", "ubuntu"]
    with patch("lurker_test_suites.center.spawn") as spawn:
        call("collect", "--job", first)
        spawn.assert_called_once()
    import os

    lease = run.acquire()
    try:
        assert call("pause", first)[0]["status"] == "pausing"
        assert call("resume", first)[0]["status"] == "queued"
        assert call("abort", "--job", first)[0]["status"] == "aborting"
        assert call("job", first)["actions"] == []
    finally:
        os.close(lease)


def test_round_operations_use_frozen_targets_for_named_and_partial_inventories(lab, version, capsys):
    from lurker_lab.suites.qa_planner import prepare_qa
    from lurker_test_suites.catalog import Catalog
    from lurker_test_suites.history import Run
    from lurker_test_suites.site import edit_host, round_site

    site = edit_host(lab, "remove", "debian", {})
    site = edit_host(site, "add", "blue", {"ssh": "qa-blue", "target": "debian", "output_root": "/lab"})
    catalog = Catalog(site)
    selected = catalog.select("default", ["blue"], {"blue": ["S01"]})
    root = prepare_qa(
        round_site(site, ["blue"]),
        BUILD,
        version=version,
        **catalog.plan("default", selected, complete=False),
    )
    run = Run(site, root.name)
    run.register(site, ["blue"], "default", "Default", selected)
    options = ["--config", str(site.path), "--round", root.name]
    with patch("lurker_lab.suites.cli.recover_host", return_value={"recovered": True}) as recover:
        assert main(["recover", *options, "--host", "blue"]) == 0
        assert recover.call_args.args == (root, round_site(site, ["blue"]), "debian")
        assert main(["recover", *options, "--host", "ubuntu"]) == 64
        recover.assert_called_once()
    with patch("lurker_lab.suites.coordinator.SSH", side_effect=AssertionError("unexpected SSH")):
        assert main(["abort", *options]) == 2
        assert main(["collect", *options, "--no-wait"]) == 2
    assert run.detail("blue")["status"] == "aborted"
    edit_host(site, "edit", "blue", {"ssh": "replaced"})
    with patch("lurker_lab.suites.cli.collect_round") as collect:
        assert main(["collect", *options]) == 64
        collect.assert_not_called()
    assert "original host" in capsys.readouterr().err


def test_cli_build_files_select_only_named_hosts_or_override_a_default(lab, tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    options = ["run", "--config", str(lab.path)]
    with patch("lurker_test_suites.center.Center.submit", return_value=[]) as submit:
        assert main(options + ["--build-file", "debian=one = two.deb", "--case", "S01"]) == 0
        assert submit.call_args.args[:4] == (None, "default", ["debian"], {"debian": ["S01"]})
        assert submit.call_args.kwargs["build_files"] == {"debian": tmp_path / "one = two.deb"}
        assert main(options + ["--build", BUILD, "--build-file", "ubuntu=mine.deb"]) == 0
        assert submit.call_args.args[:4] == (BUILD, "default", ["debian", "ubuntu"], None)
        assert submit.call_args.kwargs["build_files"] == {"ubuntu": tmp_path / "mine.deb"}
        assert (
            main(
                options
                + [
                    "--cell",
                    "ubuntu/S01",
                    "--cell",
                    "debian/A01",
                    "--build-file",
                    "ubuntu=u.deb",
                    "--build-file",
                    "debian=d.deb",
                ]
            )
            == 0
        )
        assert submit.call_args.args[2:4] == (["ubuntu", "debian"], {"ubuntu": ["S01"], "debian": ["A01"]})
        assert submit.call_args.kwargs["build_files"] == {
            "debian": tmp_path / "d.deb",
            "ubuntu": tmp_path / "u.deb",
        }
        for invalid in (
            [],
            ["--build-file", "=missing.deb"],
            ["--build-file", "debian"],
            ["--build-file", "ubuntu=a.deb", "--build-file", "ubuntu=b.deb"],
        ):
            assert main(options + invalid) == 64
        assert submit.call_count == 3
    assert "--build-file HOST=PATH" in capsys.readouterr().err


def test_synchronous_file_pilot_publishes_history_without_a_build(lab, version, tmp_path, capsys):
    from lurker_lab.common.transport.ssh import RemoteError
    from lurker_test_suites.center import Center

    file = tmp_path / "pilot.deb"
    file.write_bytes(b"test file")
    with (
        patch("lurker_lab.suites.cli.load_site", return_value=lab),
        patch("lurker_lab.suites.qa_planner.tools_identity", return_value=version),
        patch("lurker_lab.suites.coordinator.SSH", side_effect=RemoteError("offline")),
        patch("lurker_lab.common.transport.contact.poll", side_effect=TimeoutError("deadline")),
    ):
        assert (
            main(
                [
                    "pilot",
                    "--config",
                    str(lab.path),
                    "--host",
                    "debian",
                    "--build-file",
                    f"debian={file}",
                    "--suite",
                    "cli-options",
                ]
            )
            == 2
        )
    assert "qualification_report=" in capsys.readouterr().out
    [job] = Center(lab.path).overview()["jobs"]
    assert job["status"] == "incomplete" and job["build_file"] == "pilot.deb"
    assert job["package_bytes"] == file.stat().st_size
    assert Path(job["report"]).is_file()
    assert "Operator-selected package" in Path(job["report"]).read_text()


def test_all_command_forwards_a_local_override_and_csv(tmp_path):
    result = {"round": "pilot-control", "revision": 1, "verdict": "PASS", "counts": {}}
    file = tmp_path / "mine.deb"
    with (
        patch("lurker_lab.suites.cli.load_site", return_value="site"),
        patch("lurker_lab.suites.cli.start_round", return_value=result) as start,
    ):
        assert (
            main(["all", "--build", BUILD, "--selection", "cases.csv", "--build-file", f"debian={file}"]) == 0
        )
    start.assert_called_once_with(
        "site", BUILD, suites=("all",), selection=Path("cases.csv"), build_files={"debian": file}
    )
