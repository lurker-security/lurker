"""Stage optional Linux drivers with their verified sources. Never install or load them."""

import os
from pathlib import Path
import re
import shutil
import subprocess

from lurker_lab.common.downloads import extract_sdk, fetch_pinned
from lurker_lab.common.linux_kernel import matching_release
from lurker_lab.common.records import atomic_json, sha256_file


def source_record(source):
    repository, revision = source["repository"], source["revision"]
    if not re.fullmatch(r"[a-zA-Z0-9_-]+/[a-zA-Z0-9_-]+", repository) or not re.fullmatch(r"[a-f0-9]{40}", revision):
        raise ValueError("Invalid experimental Linux source identity")
    return {"url": f"https://codeload.github.com/{repository}/tar.gz/{revision}",
            "version": revision, "bytes": source["bytes"], "sha256": source["sha256"]}


def prepare_sources(work, cache, sources):
    stage = work / "stage"
    (stage / "sources").mkdir(parents=True)
    (stage / "licenses").mkdir()
    for project, source in sources.items():
        if not re.fullmatch(r"[a-zA-Z0-9_-]+", project):
            raise ValueError("Invalid source project name")
        archive = stage / "sources" / (project + ".tar.gz")
        shutil.copyfile(fetch_pinned(source_record(source), cache), archive)
        if sha256_file(archive) != source["sha256"]:
            raise ValueError(f"Staged {project} source checksum mismatch")
        tree = work / project
        extract_sdk(archive, tree, root=f"{project}-{source['revision']}")
        notice = tree / ("LICENSE" if (tree / "LICENSE").is_file() else "COPYRIGHT")
        shutil.copyfile(notice, stage / "licenses" / project)


def check_module(module, release):
    def field(key):
        return subprocess.check_output(["modinfo", "-F", key, module], text=True, timeout=30).strip()

    if field("name") != Path(module).stem or not matching_release(field("vermagic"), release):
        raise ValueError(f"Expected {Path(module).name} for {release}")


def publish(work, output, sources, release, module, formatter):
    stage = work / "stage"
    subprocess.run(["strip", "--strip-debug", module], check=True, timeout=30)
    check_module(module, release)
    for folder, path in (("modules", module), ("sbin", formatter)):
        (stage / folder).mkdir()
        path.rename(stage / folder / path.name)
    files = {str(path.relative_to(stage)): sha256_file(path) for path in stage.rglob("*") if path.is_file()}
    atomic_json(stage / "manifest.json", {"schema": 1, "kernel": release, "architecture": os.uname().machine,
                                          "sources": sources, "files": files})
    stage.rename(output)
