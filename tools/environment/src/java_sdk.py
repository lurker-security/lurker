"""Select a Gentoo JDK that can build the Cryptomator runtime image."""

from dataclasses import replace
from pathlib import Path, PurePosixPath
import re
import tarfile
from tempfile import TemporaryDirectory

from lurker_lab.common.downloads import extract_sdk, fetch_pinned, verify_sdk
from lurker_lab.common.records import atomic_json, read_json, sha256_file
from lurker_lab.common.source import private_directory
from .probes import capability, tool_environment, tool_probe
from .sdk_inputs import JDK_MINIMUM, java_input, jdk_major
from .sdk_steps import observe


MODULES = ("java.base", "java.compiler", "java.naming", "java.xml", "jdk.net", "jdk.unsupported")
CAPABILITY = "sdk.java-runtime-image"


def runtime_observation(host, environment, journal):
    java = tool_probe("java", host, environment, ["-version"], minimum=JDK_MINIMUM)
    observed = java["observed"]
    home = Path(observed.get("java_home") or ".")
    if java["status"] != "ready" or not home.is_absolute() or not (home / "bin/javac").is_file():
        return observed, False
    with TemporaryDirectory(prefix=".jdk-image-", dir=journal) as directory:
        image = Path(directory) / "runtime"
        jlink = observe(str(home / "bin/jlink"), ["--add-modules", ",".join(MODULES), "--no-header-files",
                        "--no-man-pages", "--strip-debug", "--compress", "zip-6", "--output", str(image)], environment)
        modules = []
        if jlink.get("exit") == 0:
            runtime = observe(str(image / "bin/java"), ["--list-modules"], environment)
            if runtime.get("exit") == 0:
                modules = sorted(line.partition("@")[0] for line in runtime["version"].splitlines())
    return observed | {"jlink": jlink, "runtime_modules": modules}, set(MODULES).issubset(modules)


def legal_notice_links(archive, root):
    links = {}
    with tarfile.open(archive, "r:gz") as source:
        for member in source:
            if not member.issym():
                continue
            path = PurePosixPath(member.name)
            if (len(path.parts) != 4 or path.parts[:2] != (root, "legal")
                    or not re.fullmatch(r"[A-Za-z0-9.]+", path.parts[2]) or path.parts[2] in {".", ".."}
                    or not re.fullmatch(r"[A-Za-z0-9_.-]+", path.name) or path.name in {".", ".."}
                    or member.linkname != "../java.base/" + path.name):
                raise ValueError("unexpected Temurin JDK archive link")
            links[str(PurePosixPath(*path.parts[1:]))] = member.linkname
    return links


def managed_observation(host, environment, identity, cache, journal, native, *, apply):
    selected = cache / "sdks/java-selected.json"
    prior = read_json(selected) if selected.exists() else None
    if prior is not None and jdk_major(prior["source"]["release"]) < JDK_MINIMUM:
        prior = None
    if prior is None and not apply:
        return native, False, []
    source = prior["source"] if prior else java_input(identity)
    release, digest = source["release"], source["sha256"]
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ValueError("invalid managed JDK archive digest")
    archive = cache / "downloads" / digest
    destination = cache / "sdks/jdk" / release
    pending = prior is None or not archive.exists() or not destination.exists()
    if pending and not apply:
        return native | {"managed_source": source, "error": "managed JDK archive or SDK is missing"}, False, []
    step_path = Path(journal) / "sdk-java.json"
    if pending:
        step = {"id": "sdk-java", "owner": identity.uid, "before": native, "source": source, "status": "started"}
        atomic_json(step_path, step)
        archive = fetch_pinned(source, cache / "downloads")
        private_directory(destination.parent)
    if (archive.is_symlink() or not archive.is_file() or archive.stat().st_size != source["bytes"]
            or sha256_file(archive) != digest):
        raise ValueError("managed JDK archive differs from its verified source")
    links = legal_notice_links(archive, release)
    if pending and not destination.exists():
        extract_sdk(archive, destination, root=release, source_links=links, preserve_links=True)
    verify_sdk(archive, destination, root=release, source_links=links)
    java = str(destination / "bin/java")
    managed = replace(host, tools=host.tools | {"java": java})
    observed, ready = runtime_observation(managed, environment, journal)
    ready = ready and Path(observed["java_home"]).resolve() == destination.resolve()
    observed |= {"managed_source": source}
    changes = []
    if pending:
        step.update(observed=observed, status="ready" if ready else "failed")
        atomic_json(step_path, step)
        if ready:
            atomic_json(selected, {"schema": 1, "source": source})
            changes.append(step)
    return observed, ready, changes


def prepare(host, identity, profile, cache, journal, *, apply):
    engines = profile.get("directory_engines", ("cryptomator",))
    if host.id != "gentoo" or "cryptomator" not in engines:
        return {}, [], []
    environment = tool_environment(host, profile)
    observed, ready = runtime_observation(host, environment, journal)
    changes = []
    if not ready and "java" not in host.tools:
        observed, ready, changes = managed_observation(host, environment, identity, Path(cache), journal, observed,
                                                       apply=apply)
    record = capability(CAPABILITY, {"modules": list(MODULES), "minimum_major": JDK_MINIMUM}, observed, ready,
                        f"Apply setup or select JDK {JDK_MINIMUM} or later with runtime image support.")
    tools = {"java": observed["path"]} if ready else {}
    return tools, changes, [record]
