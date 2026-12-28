import asyncio
from unittest.mock import patch

from lurker_test_suites.center import Center
from lurker_test_suites.tui.app import Console
from lurker_test_suites.tui.files import BuildFiles, PackagePath
from lurker_test_suites.tui.launch import LaunchPanel, Review
from lurker_test_suites.tui.widgets import Table
from release_fixture import BUILD
from textual.widgets import Button, Input, Select, Static


def test_browse_a_package_without_a_publication_and_review_only_its_host(lab, tmp_path):
    directory = tmp_path / "packages"
    directory.mkdir()
    package = directory / "local [12].deb"
    package.write_bytes(b"test")
    (directory / "not-for-debian.rpm").write_bytes(b"rpm")
    (directory / "link.deb").symlink_to(package)

    async def check():
        center = Center(lab.path)
        app = Console(center)
        with (
            patch("lurker_test_suites.center.builds", return_value=[]),
            patch.object(center, "submit", return_value=[{"id": "new"}]) as submit,
        ):
            async with app.run_test(size=(80, 24)) as pilot:
                assert app.query_one("#run", Button).disabled
                await pilot.press("f6", "enter")
                assert isinstance(app.screen, PackagePath)
                field = app.screen.query_one("#package-path", Input)
                field.value = str(directory / "not-for-debian.rpm")
                await pilot.press("enter")
                assert ".deb" in str(app.screen.query_one("#problem", Static).content)
                field.value = str(directory)
                await pilot.press("enter")
                assert app.screen.query_one("#entries", Table).row_count == 2
                await pilot.press("down", "enter")
                assert isinstance(app.screen, BuildFiles)
                assert app.screen.files == {"debian": package}
                await pilot.click("#apply-files")
                assert not app.query_one("#run", Button).disabled
                await pilot.press("ctrl+r")
                assert isinstance(app.screen, Review)
                assert app.screen.selection["hosts"] == ["debian"]
                assert app.screen.selection["build"] is None
                submit.assert_not_called()
                await pilot.click("#start")
                await app.workers.wait_for_complete()
                submit.assert_called_once_with(
                    build=None,
                    campaign="default",
                    hosts=["debian"],
                    matrix=None,
                    expected=center.overview()["revision"],
                    build_files={"debian": package},
                )

    asyncio.run(check())


async def assign(pilot, app, path):
    await pilot.press("enter")
    app.screen.query_one("#package-path", Input).value = str(path)
    await pilot.press("enter")
    assert isinstance(app.screen, BuildFiles)


def test_mixed_builds_preserve_files_until_cleared_or_inventory_changes(lab, tmp_path):
    package = tmp_path / "candidate.deb"
    package.write_bytes(b"test")

    async def check():
        center = Center(lab.path)
        app = Console(center)
        with patch("lurker_test_suites.center.builds", return_value=[{"id": BUILD, "targets": ["debian"]}]):
            async with app.run_test(size=(80, 24)) as pilot:
                panel = app.query_one(LaunchPanel)
                assert panel.names == ["debian"]
                await pilot.click("#files")
                await pilot.press("down")
                await assign(pilot, app, package)
                assert not app.screen.query_one("#fallback", Select).value
                app.screen.query_one("#fallback", Select).value = BUILD
                await pilot.click("#apply-files")
                await pilot.press("f5")
                assert panel.selection()["build_files"] == {"ubuntu": package}
                assert panel.selection()["build"] == BUILD
                assert panel.names == ["debian", "ubuntu"]
                await pilot.press("f6", "down", "delete", "escape")
                assert panel.files == {"ubuntu": package}
                await pilot.press("f6", "down", "delete")
                await pilot.click("#apply-files")
                assert panel.names == ["debian"]
                assert "build_files" not in panel.selection()
                await pilot.press("f6")
                await assign(pilot, app, package)
                await pilot.click("#apply-files")
                assert panel.files
                panel.load(app.data | {"revision": "changed"})
                assert not panel.files

    asyncio.run(check())


def test_file_only_matrix_sends_only_the_marked_hosts_package(lab, tmp_path):
    first = tmp_path / "debian.deb"
    second = tmp_path / "ubuntu.deb"
    first.write_bytes(b"one")
    second.write_bytes(b"two")

    async def check():
        center = Center(lab.path)
        app = Console(center)
        with patch.object(center, "submit", return_value=[{"id": "new"}]) as submit:
            async with app.run_test(size=(80, 24)) as pilot:
                await pilot.press("f6")
                await assign(pilot, app, first)
                await pilot.press("down")
                await assign(pilot, app, second)
                await pilot.click("#apply-files")
                await pilot.press("f2")
                await app.workers.wait_for_complete()
                key = app.screen.query_one("#matrix", Table).current()
                await pilot.press("right", "space", "ctrl+r")
                assert isinstance(app.screen, Review)
                assert app.screen.selection["build_files"] == {"ubuntu": second}
                await pilot.click("#start")
                await app.workers.wait_for_complete()
                assert submit.call_args.kwargs["matrix"] == {"ubuntu": [key]}
                assert submit.call_args.kwargs["build"] is None

    asyncio.run(check())


def test_terminal_finds_a_saved_file_and_names_it_when_retrying(lab, run):
    async def check():
        center = Center(lab.path)
        app = Console(center)
        overview = center.overview()
        name = "candidate [12].deb"
        failed = center.detail(run.id + ".debian") | {
            "status": "failed",
            "actions": ["retry"],
            "build": "manual",
            "build_file": name,
            "package_bytes": 123,
        }
        overview["jobs"][0] = failed
        with (
            patch.object(center, "overview", return_value=overview),
            patch.object(center, "detail", return_value=failed),
        ):
            async with app.run_test(size=(80, 24)) as pilot:
                app.query_one("#job-search", Input).value = "Candidate"
                await pilot.pause()
                jobs = app.query_one("#jobs", Table)
                assert jobs.row_count == 1 and jobs.get_row_at(0)[-1].plain == name
                await pilot.press("enter")
                info = str(app.screen.query_one("#info", Static).content)
                assert name in info and "Package bytes   123" in info
                await pilot.press("r")
                prompt = " ".join(str(item.content) for item in app.screen.query(Static))
                assert name in prompt and "saved copy" in prompt

    asyncio.run(check())
