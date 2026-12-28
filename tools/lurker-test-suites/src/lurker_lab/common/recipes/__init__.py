"""Build inputs and component identities."""

from pathlib import Path


def checkout_scripts(source):
    """Use the selected product revision's recipes, including pre-move checkouts."""
    source = Path(source)
    build = source / "tools/build"
    for root in (source / "tools/lurker-build/src", build / "src", build):
        if (root / "packaging").is_dir() or (root / "backends").is_dir():
            return root
    return legacy_scripts(source)


def legacy_scripts(source):
    scripts = Path(source) / "tools/lurker-lab/scripts"
    if not scripts.exists() and (Path(source) / "scripts").is_dir():
        return Path(source) / "scripts"
    return scripts


def prerequisite_scripts(source):
    """Read host builders from the selected checkout, including earlier releases."""
    builders = Path(source) / "tools/lurker-env/src/builders"
    if builders.is_dir():
        return builders
    previous = Path(source) / "tools/environment/src/builders"
    if previous.is_dir():
        return previous
    scripts = Path(source) / "tools/environment/scripts"
    return scripts if scripts.is_dir() else legacy_scripts(source) / "prerequisites"


def script_test_directories(source):
    """Discover only checkout script tests, with their original unqualified IDs."""
    tools = Path(source) / "tools"
    for build in ("lurker-build", "build"):
        if (tools / build / "tests/scripts").is_dir():
            env = "lurker-env" if (tools / "lurker-env/tests/scripts").is_dir() else "environment"
            suites = "lurker-test-suites" if (tools / "lurker-test-suites/tests/scripts").is_dir() else "qa"
            return [tools / owner / "tests/scripts" for owner in (build, env, suites)]
    return [legacy_scripts(source) / "tests"]
