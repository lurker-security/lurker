"""Source operations for offline schema 1 and 2 controls only."""

from pathlib import Path

from lurker_lab.build import dragonfly_abi, macos_release, release, source_controls
from lurker_lab.common.dragonfly_recipe import OPERATION as DRAGONFLY_GO_ABI
from lurker_lab.common.recipes.native_inputs import NativeInputs
from lurker_lab.environment.profiles import load_profile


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
