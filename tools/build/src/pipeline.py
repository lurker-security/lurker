"""One native release, followed by its distribution audit. No installation."""

from functools import partial
from pathlib import Path

from lurker_lab.common.packages import SUFFIX, target
from lurker_lab.common.records import sha256_file
from lurker_lab.common.recipes.release_profile import BACKENDS, LINUX, PRODUCTS
from .deb_build import build_deb
from .linux_build import build_linux
from .macos_release import build_macos
from .netbsd_build import build_netbsd
from .openbsd_build import build_openbsd
from .pkg_build import build_pkg
from .release import build_unix
from .source_check import source_clean
from .stage import RELEASE_SECONDS, Stage


PACKAGERS = {"debian": build_deb, "ubuntu": build_deb, "archlinux": partial(build_linux, kind="arch"),
             "fedora": partial(build_linux, kind="rpm"), "opensuse": partial(build_linux, kind="rpm"),
             "gentoo": partial(build_linux, kind="gentoo"),
             "freebsd": build_pkg, "dragonflybsd": build_pkg, "netbsd": build_netbsd, "openbsd": build_openbsd}


def recipes(host, version, *, hammer2=True):
    backends = sorted(BACKENDS["linux" if host in LINUX else host])

    def check(name, expected=True, comparison="exact"):
        return {"id": name, "comparison": comparison, "expected": expected}

    release = {"timeout_seconds": RELEASE_SECONDS, "parameters": {"version": version, "backends": backends, "products": PRODUCTS},
               "assertions": [check("source-clean"), check("native-build-exit", 0), check("staged-manifest-valid"),
                              check("staged-products", PRODUCTS, "set"), check("backend-set", backends, "set")]}
    package = {"timeout_seconds": RELEASE_SECONDS, "parameters": {"version": version},
               "assertions": [check("source-clean"), check("native-package-exit", 0), check("native-package-valid")]}
    if host == "netbsd" and hammer2:
        package["assertions"].append(check("hammer2-package-exit", 0))
    return {"B04": release} if host == "macos" else {"B04": release, "B05": package}


def package_name(host):
    return host + "/" + ("Lurker" if host == "macos" else "lurker") + SUFFIX[host]


def produce(job, inputs, identity, cache, assets, runtimes, version, deadline, report, check_space):
    host = identity.host_id
    plan = recipes(host, version)
    state = {}

    def run(name, action):
        check_space(name)
        stage = Stage(job, name, plan[name], deadline)
        report["stages"].append(stage.record)
        try:
            stage.run(action)
        finally:
            report["retained"].extend(stage.retained)
            if stage.cleanup in {"unknown", "retained"}:
                report["retained"].append({"kind": "workspace", "stage": name})

    if host == "macos":
        run("B04", lambda stage: build_macos(stage, inputs, identity, cache, state, assets, runtimes))
        candidate = state["staged"]
        path = Path(candidate["archive"])
    else:
        run("B04", lambda stage: build_unix(stage, inputs, identity, cache, state))

        def package(stage):
            source_clean(stage, inputs)
            PACKAGERS[host](stage, inputs, identity, state, *([assets] if host in LINUX else []))

        run("B05", package)
        candidate = state["candidate"]
        path = Path(candidate["path"])
    if (path.parent != Path(job) / "output/evidence" or path.is_symlink() or not path.is_file()
            or path.stat().st_nlink != 1 or not path.name.endswith(SUFFIX[host])
            or candidate["version"] != version or sha256_file(path) != candidate["sha256"]):
        raise ValueError("native distribution differs from the verified output")
    record = dict(target(host), path=package_name(host), bytes=path.stat().st_size,
                  sha256=candidate["sha256"], version=version, product_commit=inputs.product["commit"])
    if host == "netbsd":
        report["hammer2"] = state["hammer2"]
    return path, record
