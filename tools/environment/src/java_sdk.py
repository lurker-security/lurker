"""Check the selected Gentoo JDK can link the Cryptomator runtime."""

from pathlib import Path
from tempfile import TemporaryDirectory

from lurker_lab.common.checks.probes import observe
from .probes import capability, tool_environment, tool_probe
from .sdk_inputs import JDK_MINIMUM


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


def prepare(host, identity, profile, cache, journal, *, apply):
    engines = profile.get("directory_engines", ("cryptomator",))
    if host.id != "gentoo" or "cryptomator" not in engines:
        return {}, [], []
    environment = tool_environment(host, profile)
    observed, ready = runtime_observation(host, environment, journal)
    record = capability(CAPABILITY, {"modules": list(MODULES), "minimum_major": JDK_MINIMUM}, observed, ready,
                        f"Apply setup or select JDK {JDK_MINIMUM} or later with runtime image support.")
    tools = {"java": observed["path"]} if ready else {}
    return tools, [], [record]
