"""Source operations for offline schema 1 and 2 controls only."""

from pathlib import Path

import sys

for tool in ("lurker-build", "lurker-env"):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / tool / "src"))

from lurker_build.engine import (deb_build, dragonfly_abi, linux_build, macos_release, netbsd_build,
                              openbsd_build, pkg_build, release, source_check, source_controls)
from lurker_lab.common.dragonfly_recipe import OPERATION as DRAGONFLY_GO_ABI
from lurker_lab.common.recipes.native_inputs import NativeInputs
from lurker_lab.common.records import atomic_json, sha256_file
from lurker_env.environment.profiles import load_profile


class ArchiveInputs(NativeInputs):
    profile = staticmethod(load_profile)

    def run_source(self, case, context):
        operation = case.recipe["operation"]
        identity, state = context["identity"], context["state"]
        if operation == DRAGONFLY_GO_ABI:
            return dragonfly_abi.run_dragonfly_abi(case, self, identity, context["roots"])
        if operation == "release-build":
            root = Path(context["roots"]["cache_root"]) / "product-builds"
            if identity.host_id == "macos":
                return macos_release.build_macos(case, self, identity, root, state,
                                                 context["assets"], context["build_runtimes"])
            return release.build_unix(case, self, identity, root, state)
        checks = {"workspace-check": source_controls.workspace_check,
                  "workspace-tests": source_controls.workspace_tests,
                  "script-tests": source_controls.script_tests}
        return checks[operation](case, self)

    def source_clean(self, case):
        source_check.source_clean(case, self)

    def package(self, case, identity, state, kind, assets=None):
        if kind == "deb":
            return deb_build.build_deb(case, self, identity, state, assets)
        if kind in {"arch", "gentoo", "rpm"}:
            return linux_build.build_linux(case, self, identity, state, assets, kind)
        builders = {"pkg": pkg_build.build_pkg, "netbsd": netbsd_build.build_netbsd,
                    "openbsd": openbsd_build.build_openbsd}
        return builders[kind](case, self, identity, state)

    def audit_saved_dmg(self, case, state, assets):
        candidate = state["candidate"]
        original, request, output, journal = [case.work / name for name in
                                             ("dmg-inputs.json", "dmg-request.json", "dmg-result.json", "dmg-audit")]
        atomic_json(original, candidate["dmg_inputs"])
        parameters = {name: candidate[name] for name in ("sha256", "bytes", "version", "architecture")}
        atomic_json(request, parameters | {"candidate": str(candidate["path"]), "inputs": str(original),
                    "inputs_sha256": sha256_file(original), "commit": self.product["commit"], "assets": assets})
        result = case.operation("saved-dmg-audit", macos_release.worker_argv(self, "macos_dmg", request, journal, output),
                                self.source, self.environment, timeout_seconds=7200)
        try:
            audited = macos_release.output_record(output)
            macos_release.capture_commands(case, journal, macos_release.AUDIT_JOBS, "saved-dmg")
        except (OSError, ValueError, KeyError, TypeError):
            audited = {}
        case.add_evidence("saved-dmg-audit-result", audited)
        if audited.get("retained") is not False:
            macos_release.retain_uncertain(case, journal)
        if (result["exit"] != 0 or audited.get("valid") is not True or audited.get("detached") is not True
                or audited.get("retained") is not False or audited.get("sha256") != candidate["sha256"]
                or audited.get("app") != str(journal / "Lurker.app")):
            case.block("setup", {"capability": "saved-dmg-readonly-audit"})
        state["staged"] = {"archive": candidate["path"], "kind": "macos-dmg", "sha256": candidate["sha256"],
                           "app": journal / "Lurker.app", "files": candidate["files"],
                           "version": candidate["version"], "observation": audited}
