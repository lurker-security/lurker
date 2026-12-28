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
    assert call("job", first)["actions"] == ["collect"]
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
