import os
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

import pytest
from lurker_lab.common.packages import publish_manifest
from lurker_lab.common.records import atomic_json, read_json
from lurker_test_suites.center import Center
from lurker_test_suites.history import Run
from release_fixture import BUILD


@pytest.fixture
def center(lab, version, monkeypatch):
    leases = []

    def reserve(site, run):
        leases.append(run.acquire())

    monkeypatch.setattr("lurker_test_suites.center.spawn", reserve)
    monkeypatch.setattr("lurker_lab.suites.qa_planner.tools_identity", lambda owner: version)
    yield Center(lab.path)
    for descriptor in leases:
        os.close(descriptor)


def test_overview_includes_only_release_publications_and_preserves_host_edits(center, lab):
    parent = lab.roots["package_root"]
    # An aborted Build can publish a valid manifest with no usable packages.
    empty = parent / BUILD.replace("20261201", "20261202")
    empty.mkdir()
    publish_manifest(empty, {}, plan={"operation": empty.name})
    (parent / "build-not-final").mkdir()
    (parent / BUILD.replace("bb", "cc")).symlink_to(parent / BUILD)
    before = center.overview()
    assert before["jobs"] == []
    assert before["builds"] == [{"id": BUILD, "targets": ["debian", "ubuntu"]}]
    assert len(before["targets"]) == 11
    assert before["campaigns"]["default"]["groups"] == ["cli"]
    center.update_host("edit", "debian", {"ssh": "new-name"}, before["revision"])
    assert Center(lab.path).overview()["hosts"][0]["ssh"] == "new-name"
    with pytest.raises(ValueError, match="Refresh"):
        center.update_host("remove", "ubuntu", {}, before["revision"])
    with pytest.raises(ValueError, match="Refresh"):
        center.submit(BUILD, expected=before["revision"])
    with pytest.raises(ValueError, match="Refresh"):
        center.matrix(expected=before["revision"])


def test_partial_and_asymmetric_dispatch_and_controls(center, lab):
    choices = {"debian": ["S01"], "ubuntu": ["E01"]}
    jobs = center.submit(BUILD, matrix=choices)
    assert [j["host"] for j in jobs] == ["debian", "ubuntu"]
    assert jobs[0]["round"] == jobs[1]["round"]
    run = Run(lab, jobs[0]["round"])
    assert {k.split("/")[0] for k in run.request["jobs"]["ubuntu"]["selected"]} == {"E01"}
    assert jobs[0]["planned"] == 3
    fresh = Center(lab.path)
    assert fresh.overview()["jobs"] == jobs
    first = jobs[0]["id"]
    assert fresh.control(first, "pause")[0]["actions"] == ["resume", "abort"]
    assert center.detail(first)["status"] == "pausing"
    assert center.control(first, "resume")[0]["status"] == "queued"
    assert fresh.control(first, "abort")[0]["status"] == "aborting"
    assert fresh.detail(jobs[1]["id"])["status"] == "queued"
    assert read_json(run.launch / "debian/control.json")["generation"] == 3
    for action in ("abort", "resume", "collect", "retry"):
        with pytest.raises(ValueError, match="Cannot"):
            center.control(first, action)
    with pytest.raises(ValueError, match="active"):
        center.update_host("remove", "ubuntu", {})
    with pytest.raises(ValueError, match="active"):
        center.submit(BUILD, hosts=["ubuntu"])


def test_duplicate_native_targets_are_isolated(center, lab):
    center.update_host("add", "mirror", {"target": "debian", "ssh": "mirror", "output_root": "/lab"})
    jobs = center.submit(BUILD, "commands")
    assert len({j["round"] for j in jobs}) == 2
    assert {j["host"] for j in jobs} == {"mirror", "debian", "ubuntu"}
    assert all(j["campaign"] == "commands" and j["selected"] > 1 for j in jobs)
    mirror = next(j for j in jobs if j["host"] == "mirror")
    assert Run(lab, mirror["round"]).request["jobs"]["mirror"]["ssh"] == "mirror"


def test_retry_explains_when_cleanup_keeps_a_failed_host_reserved(center, run):
    finished = {"debian": {"status": "failed", "recovery_required": True}, "ubuntu": {"status": "passed"}}
    atomic_json(run.directory / "finished.json", {"revision": 1, "jobs": finished})
    atomic_json(run.directory / "debian-cases.json", [])
    with pytest.raises(ValueError, match="Cannot retry.*cleanup.*debian"):
        center.control(run.id + ".debian", "retry")


def test_failed_retry_preserves_one_hosts_exact_assignments_and_original_history(center, run):
    finished = {"revision": 1, "jobs": {"debian": {"status": "failed"}, "ubuntu": {"status": "passed"}}}
    atomic_json(run.directory / "finished.json", finished)
    for host in ("debian", "ubuntu"):
        atomic_json(run.directory / f"{host}-cases.json", [])
    failed = run.id + ".debian"
    with pytest.raises(ValueError, match="Cannot retry"):
        center.control(run.id + ".ubuntu", "retry")
    original = run.request
    changed = run.request
    changed["jobs"]["debian"]["package"] = "0" * 64
    atomic_json(run.directory / "run.json", changed)
    with pytest.raises(ValueError, match="package"):
        center.control(failed, "retry")
    atomic_json(run.directory / "run.json", original)
    previous = center.detail(failed)
    [retry] = center.control(failed, "retry")
    assert retry["id"] != failed and retry["retry_of"] == failed
    assert retry["build"] == previous["build"] and retry["host"] == previous["host"]
    assert Run(center.site(), retry["round"]).request["jobs"] == {"debian": original["jobs"]["debian"]}
    assert center.detail(failed) == previous
    assert len(center.overview()["jobs"]) == 3


def test_restart_uses_existing_archive_and_rejects_colliding_submissions(center, run):
    assert center.control(run.id + ".debian", "collect")[0]["status"] == "queued"
    assert {j["status"] for j in center.overview()["jobs"]} == {"queued"}
    with pytest.raises(ValueError, match="Cannot"):
        center.control(run.id + ".ubuntu", "collect")


def test_concurrent_clients_submit_only_once(center):
    def submit():
        try:
            return center.submit(BUILD, "commands", ["debian"])[0]["status"]
        except ValueError as error:
            assert "active" in str(error)
            return "rejected"

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = [pool.submit(submit) for _ in range(2)]
    assert sorted(f.result() for f in results) == ["queued", "rejected"]


def test_reject_invalid_build_and_never_expand_empty_selections(center, lab):
    for kwargs in ({"hosts": []}, {"matrix": {}}, {"hosts": ["debian"], "matrix": {"debian": []}}):
        with pytest.raises(ValueError):
            center.submit(BUILD, **kwargs)
    with pytest.raises(ValueError):
        center.submit("../" + BUILD)
    (lab.roots["package_root"] / BUILD / "debian/fixture.deb").write_text("different")
    with pytest.raises(ValueError, match="differs"):
        center.submit(BUILD)
    assert center.overview()["jobs"] == []


def test_preparation_failure_leaves_no_jobs_or_package_reservations(center, lab, monkeypatch):
    from lurker_lab.suites.qa_planner import prepare_qa

    center.update_host("add", "mirror", {"target": "debian", "ssh": "mirror", "output_root": "/lab"})
    release = lab.roots["package_root"] / BUILD
    attempts = []

    def fail_second(site, build, **options):
        attempts.append(list(site.hosts))
        if len(attempts) == 2:
            assert center.overview()["jobs"] == []
            assert len(list(release.glob(".using-*"))) == 1
            raise OSError("second archive unavailable")
        return prepare_qa(site, build, **options)

    with monkeypatch.context() as context:
        context.setattr("lurker_test_suites.center.prepare_qa", fail_second)
        with pytest.raises(OSError, match="second archive"):
            center.submit(BUILD, "commands")
    assert attempts == [["debian", "ubuntu"], ["debian"]]
    assert center.overview()["jobs"] == []
    assert not list(release.glob(".using-*"))
    assert not list(lab.roots["test_root"].glob("pilots/pilot-*"))
    assert len(center.submit(BUILD, "commands")) == 3


def test_release_change_during_planning_rolls_back_instead_of_dispatching(center, lab, monkeypatch):
    from lurker_lab.suites.qa_planner import prepare_qa

    def change_package(site, build, **options):
        (site.roots["package_root"] / build / "debian/fixture.deb").write_bytes(b"changed")
        return prepare_qa(site, build, **options)

    monkeypatch.setattr("lurker_test_suites.center.prepare_qa", change_package)
    with pytest.raises(ValueError, match="package"):
        center.submit(BUILD, "commands", ["debian"])
    assert center.overview()["jobs"] == []
    assert not list(lab.roots["package_root"].glob("*/.using-*"))


def test_index_failure_rolls_back_only_this_submission(center, lab, monkeypatch):
    from lurker_test_suites.center import publish

    [existing] = center.submit(BUILD, "commands", ["ubuntu"])
    release = lab.roots["package_root"] / BUILD
    pin = release / (".using-" + existing["round"])
    assert pin.is_file()

    def fail_index(source, destination, rollback):
        if destination.parent.name == "center":
            raise OSError("index unavailable")
        publish(source, destination, rollback)

    monkeypatch.setattr("lurker_test_suites.center.publish", fail_index)
    with pytest.raises(OSError, match="index unavailable"):
        center.submit(BUILD, "commands", ["debian"])
    assert center.overview()["jobs"] == [existing]
    assert list(release.glob(".using-*")) == [pin]
    assert [p.name for p in lab.roots["test_root"].glob("pilots/pilot-*")] == [existing["round"]]


def test_a_synchronous_pilot_cannot_pin_or_dispatch_an_already_busy_host(center, lab, monkeypatch):
    from lurker_lab.suites.coordinator import run_pilot

    [job] = center.submit(BUILD, "commands", ["debian"])

    def unexpected(*_args, **_options):
        pytest.fail("A busy SSH target reached dispatch")

    monkeypatch.setattr("lurker_lab.suites.coordinator.execute_round", unexpected)
    with pytest.raises(ValueError, match="active"):
        run_pilot(lab, BUILD, "debian", suites=["cli-options"], cases=[])
    assert [p.name for p in lab.roots["test_root"].glob("pilots/pilot-*")] == [job["round"]]
    assert [p.name for p in lab.roots["package_root"].glob("*/.using-*")] == [".using-" + job["round"]]


def test_ssh_reservation_applies_to_another_inventory_in_the_same_workspace(center, lab):
    from lurker_test_suites.site import edit_host, initialize

    alternate = initialize(lab.path.with_name("other.toml"), lab.output_root)
    alternate = edit_host(
        alternate, "add", "blue", {"target": "debian", "ssh": "qa-debian", "output_root": "/lab"}
    )
    other = Center(alternate.path)
    (first,) = center.submit(BUILD, hosts=["debian"], matrix={"debian": ["S01"]})
    assert other.overview()["hosts"][0]["reserved_by"] == first["id"]
    with pytest.raises(ValueError, match="active"):
        other.submit(BUILD, hosts=["blue"])
    with pytest.raises(ValueError, match="active"):
        other.update_host("remove", "blue", {})
    blank = initialize(lab.path.with_name("blank.toml"), lab.output_root)
    with pytest.raises(ValueError, match="active"):
        Center(blank.path).update_host(
            "add", "red", {"target": "debian", "ssh": "qa-debian", "output_root": "/lab"}
        )
    assert not Center(blank.path).overview()["hosts"]
    assert center.overview()["hosts"][1]["reserved_by"] is None


def test_finalizing_host_has_no_case_controls(center, run):
    job = f"{run.id}.debian"
    atomic_json(
        run.launch / "debian/progress.json",
        {"round": run.id, "host": "debian", "planned": 3, "completed": 3, "current_key": None},
    )
    assert center.detail(job)["actions"] == ["collect"]
    center.control(job, "collect")
    assert center.detail(job)["status"] == "collecting"
    assert center.detail(job)["actions"] == []
    with pytest.raises(ValueError, match="Cannot abort"):
        center.control(job, "abort")


def test_interrupted_abort_never_launches_an_unselected_peer(center, run):
    first = run.id + ".debian"
    second = run.id + ".ubuntu"
    with patch("lurker_lab.common.transport.ssh.SSH", side_effect=AssertionError("unexpected SSH")):
        [job] = center.control(first, "abort")
        assert job["status"] == "interrupted" and job["actions"] == ["collect"]
        assert "before launch" in job["message"]
        assert not run.running()
        assert not (run.launch / "ubuntu/control.json").exists()
        assert center.detail(second)["actions"] == ["collect", "abort"]
        with pytest.raises(ValueError, match="Cannot"):
            center.control(first, "abort")
        assert center.control(second, "abort")[0]["status"] == "aborting"
        assert run.running()


@pytest.mark.parametrize("confirmed", [True, False])
def test_interrupted_abort_reaches_only_the_original_claim(center, run, lab, confirmed):
    from lurker_lab.common.records import sha256_file

    local = run.launch / "debian"
    local.mkdir(mode=0o700)
    request = {
        "host": {"id": "debian"},
        "round": run.id,
        "plan_sha256": run.request["plan_sha256"],
        "tools_sha256": sha256_file(run.root / "tools.zip"),
        "tools_path": "/lab/tools.zip",
        "python": "python3",
    }
    atomic_json(local / "request.json", request)
    claim = {"request_sha256": sha256_file(local / "request.json")}
    atomic_json(local / "launch-intent.json", claim)
    atomic_json(local / "dispatch.json", claim | {"job_root": "/lab/jobs/" + run.id})
    with patch("lurker_lab.common.transport.ssh.SSH") as transport:
        transport.return_value.host = lab.hosts["debian"]
        transport.return_value.python.return_value.stdout = b"true" if confirmed else b"false"
        [job] = center.control(run.id + ".debian", "abort")
        transport.assert_called_once_with(lab.hosts["debian"])
        transport.return_value.python.assert_called_once()
    assert job["actions"] == ["collect"]
    if confirmed:
        assert read_json(local / "abort-sent.json") == claim
        assert "received" in job["message"]
    else:
        assert not (local / "abort-sent.json").exists()
        assert "confirm delivery" in job["message"]
    assert not run.running()
    assert not (run.launch / "ubuntu/launch-intent.json").exists()


def test_manual_files_bind_to_aliases_even_when_targets_repeat(center, lab, tmp_path):
    from lurker_lab.common.records import sha256_file

    center.update_host("add", "blue", {"target": "debian", "ssh": "blue", "output_root": "/lab"})
    files = {}
    for host in ("debian", "blue"):
        file = tmp_path / host / "test.deb"
        file.parent.mkdir()
        file.write_bytes(host.encode())
        files[host] = file
    jobs = center.submit(build_files=files, matrix={"blue": ["S01"], "debian": ["A01"]})
    assert {j["host"] for j in jobs} == set(files)
    assert len({j["round"] for j in jobs}) == 2
    for job in jobs:
        host = job["host"]
        assert job["target"] == "debian" and job["build"] == "manual"
        assert job["build_file"] == files[host].name
        assert job["package"] == sha256_file(files[host])
        assert job["package_bytes"] == len(host)
        assert job["selected"] == 1 if host == "blue" else job["selected"] > 1
        assert Center(lab.path).detail(job["id"])["build_file"] == files[host].name
    assert not list(lab.roots["package_root"].glob("*/.using-*"))


def test_retry_reads_the_archived_file_even_after_the_operator_replaces_it(center, lab, tmp_path):
    file = tmp_path / "override.deb"
    file.write_bytes(b"first")
    jobs = center.submit(BUILD, "commands", build_files={"debian": file})
    manual, published = jobs
    assert published["build"] == BUILD and "build_file" not in published
    assert manual["build_file"] == "override.deb" and manual["build"] == "manual"
    assert manual["round"] == published["round"]
    file.write_bytes(b"changed")
    original = Run(lab, manual["round"])
    finished = {"revision": 1, "jobs": {"debian": {"status": "failed"}, "ubuntu": {"status": "passed"}}}
    atomic_json(original.directory / "finished.json", finished)
    atomic_json(original.directory / "debian-cases.json", [])
    (lab.roots["package_root"] / BUILD / "debian/fixture.deb").unlink()
    saved = original.root / "manual/debian/override.deb"
    saved.write_bytes(b"wrong")
    with pytest.raises(ValueError, match="package"):
        center.control(manual["id"], "retry")
    assert len(center.overview()["jobs"]) == 2
    saved.write_bytes(b"first")
    [retry] = center.control(manual["id"], "retry")
    assert retry["retry_of"] == manual["id"]
    assert retry["package"] == manual["package"] and retry["build_file"] == "override.deb"
    root = Run(lab, retry["round"]).root
    assert (root / "manual/debian/override.deb").read_bytes() == b"first"
    assert read_json(root / "inventory.json")["build"] is None


def test_manual_selection_must_cover_the_reviewed_hosts(center, lab, tmp_path):
    file = tmp_path / "first.deb"
    file.write_bytes(b"one")
    with pytest.raises(ValueError, match="selected hosts"):
        center.submit(BUILD, hosts=["ubuntu"], build_files={"debian": file})
    with pytest.raises(ValueError, match="ubuntu"):
        center.submit(hosts=["debian", "ubuntu"], build_files={"debian": file})
    with pytest.raises(FileNotFoundError):
        center.submit(BUILD, build_files={"debian": file, "ubuntu": tmp_path / "missing.deb"})
    assert not center.overview()["jobs"]
    assert not list(lab.roots["package_root"].glob("*/.using-*"))
