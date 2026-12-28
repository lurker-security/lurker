import os
import sys
from pathlib import Path
from unittest.mock import patch

import pytest
from lurker_lab.common.records import read_json, sha256_file
from lurker_lab.common.transport.ssh import SSH, Identity
from lurker_lab.suites import coordinator
from lurker_lab.suites.build_files import snapshot, transfer_package
from lurker_lab.suites.frozen import verify_archive
from lurker_lab.suites.qa_planner import prepare_qa
from lurker_test_suites.site import edit_host
from release_fixture import BUILD


def test_ssh_stdin_receiver_gets_only_its_selected_file_and_reconnect_never_resends(lab, version, tmp_path):
    site = lab
    for name in lab.hosts:
        site = edit_host(site, "edit", name, {"output_root": str(tmp_path / "remote" / name)})
    local = tmp_path / "custom candidate's package.deb"
    local.write_bytes(b"manual package" * 100000)
    root = prepare_qa(
        site, BUILD, version=version, pilot="all", suites=("cli-options",), build_files={"debian": local}
    )
    frozen = verify_archive(root)
    record = read_json(root / "packages.json")["debian"]
    local.unlink()
    # Run the actual transfer receiver in a local interpreter with the same stdin as OpenSSH.
    options = [
        sys.executable,
        "-I",
        "-c",
        "import os, sys, shlex; args = shlex.split(sys.argv[2]); os.execv(args[0], args)",
    ]
    with (
        patch("lurker_lab.common.transport.ssh.ssh_options", return_value=options),
        patch.object(coordinator, "hardware_problem", return_value=None),
        patch.object(coordinator, "host_clock_problem", return_value=None),
        patch.object(coordinator, "resolve", return_value={"python": sys.executable}),
        patch.object(coordinator, "acquire_for_test"),
        patch.object(coordinator, "remote_job", return_value={"status": "running"}),
        patch.object(coordinator, "transfer_package", wraps=transfer_package) as transfer,
    ):
        for name, host in site.hosts.items():
            home = str(tmp_path / "home")
            identity = Identity(
                name,
                "Linux",
                "x86_64",
                "6.12",
                name,
                "13",
                os.getuid(),
                home,
                "e" * 64,
                "fixture-boot",
                "/usr/bin/sudo",
            )
            for _ in range(2):
                observed = coordinator.observe_host(root, frozen, host, identity, wait=False)
                assert observed["status"] == "running", observed
            work = Path(host.resolved_roots(home)["work_root"]) / root.name
            if name == "debian":
                assert sha256_file(work / record["path"]) == record["sha256"]
                assert (work / record["path"]).stat().st_mode & 0o777 == 0o600
            else:
                assert not list(work.rglob("*.deb"))
        transfer.assert_called_once()


def test_wrong_target_or_corrupt_snapshot_is_never_sent(lab, tmp_path):
    file = tmp_path / "private.deb"
    file.write_bytes(b"original")
    record = snapshot("debian", file, tmp_path / "manual")
    path = tmp_path / "manual" / record["path"]
    path.write_bytes(b"tampered")
    with patch.object(SSH, "run", side_effect=AssertionError("unexpected transfer")):
        for name, reason in (("debian", "changed"), ("ubuntu", "another target")):
            with pytest.raises(ValueError, match=reason):
                transfer_package(SSH(lab.hosts[name]), sys.executable, tmp_path, tmp_path / "out", record)
