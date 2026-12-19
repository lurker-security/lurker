"""Build the two Go tools missing from the DragonFly binary repository."""

import os
from pathlib import Path
import tempfile

from lurker_lab.common.dependencies import inputs
from lurker_lab.common.records import atomic_json, read_json, sha256_file
from lurker_lab.common.source import private_directory
from .age_sdk import supports_pq
from .probes import capability, resolve_tool, tool_environment
from .sdk_inputs import version
from .sdk_steps import command, observe


def install(go, environment, cache, journal, name, packages, *, apply):
    release = version(inputs("setup")["dragonfly"][name])
    directory = Path(cache) / "sdks" / name / release
    targets = {key: str(directory / key) for key in packages}
    steps = []
    if not directory.exists() and not directory.is_symlink():
        if not apply or not go:
            return {}, []
        parent = private_directory(directory.parent)
        with tempfile.TemporaryDirectory(prefix=".build-", dir=parent) as temporary:
            env = dict(environment, GOBIN=temporary, GOENV="off", GOTOOLCHAIN="local",
                       GOSUMDB="sum.golang.org", GOPRIVATE="", GONOSUMDB="", GOFLAGS="")
            modules = [f"{package}@v{release}" for package in packages.values()]
            steps.append(command("sdk-" + name, [go, "install", "-trimpath", *modules], env, journal,
                                 source={"packages": modules, "sumdb": env["GOSUMDB"]}))
            staging = Path(temporary)
            atomic_json(staging / "files.json", {key: sha256_file(staging / key) for key in packages})
            os.rename(staging, directory)
    private_directory(directory)
    hashes = read_json(directory / "files.json")
    for key, target in targets.items():
        if Path(target).is_symlink() or not Path(target).is_file() or hashes.get(key) != sha256_file(target):
            raise ValueError(f"managed DragonFly {key} executable digest mismatch")
    return targets, steps


def prepare(host, identity, profile, cache, journal, *, apply):
    if host.id != "dragonflybsd":
        return {}, [], []
    env = tool_environment(host, profile)
    # The vault-only build no longer needs the gocryptfs Go SDK.
    go = host.tools.get("go") or resolve_tool("go", host, env)
    paths, changes = {}, []
    native_age = resolve_tool("age", host, env) and supports_pq(resolve_tool("age-keygen", host, env), env)
    if not native_age and "age" not in host.tools and "age-keygen" not in host.tools:
        paths, changes = install(go, env, cache, journal, "age", {
            "age": "filippo.io/age/cmd/age", "age-keygen": "filippo.io/age/cmd/age-keygen"}, apply=apply)
    # The shared age SDK check follows this step and tests both executables.
    direnv = resolve_tool("direnv", host, env)
    if not direnv and "direnv" not in host.tools:
        tools, steps = install(go, env, cache, journal, "direnv",
                               {"direnv": "github.com/direnv/direnv/v2"}, apply=apply)
        paths.update(tools)
        changes.extend(steps)
        direnv = tools.get("direnv")
    actual = observe(direnv, ["version"], env)
    record = capability("sdk.direnv", {"exit": 0}, actual, actual.get("exit") == 0,
                        "Apply setup to build direnv with the native Go compiler.")
    return paths, changes, [record]
