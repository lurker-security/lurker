"""Explicit source validation. This path has no release or package action."""

from lurker_build.common.records import json_bytes
from lurker_build.common.recipes.source_recipes import bounded_close_recipe, source_definitions
from .source_controls import script_tests, workspace_check, workspace_tests
from .stage import BuildStopped, Stage, redact


CONTROLS = ("B01", "B02", "B03", "R05")


def recipes(host, lockfile):
    stages = {name: dict(host=host, parameters=params, assertions=checks, timeout_seconds=timeout)
              for name, _, _, _, timeout, _, _, _, params, checks in source_definitions(host, lockfile)}
    if host != "macos":
        stages["R05"] = bounded_close_recipe(host)
    return stages


class SourceStage(Stage):
    def add_evidence(self, label, value):
        super().add_evidence(label, value)
        self.add_log("observation-" + label, json_bytes(value))


def validate_sources(job, inputs, identity, roots, request, report, space):
    actions = {"B01": workspace_check, "B02": workspace_tests, "B03": script_tests, "R05": workspace_tests}
    plan = recipes(identity.host_id, request["lockfile_sha256"])
    for name, recipe in plan.items():
        stage = SourceStage(job, name, recipe, request["deadline"], stages=tuple(plan))
        report["stages"].append(stage.record)

        def run(current):
            if report["retained"]:
                raise BuildStopped("BLOCKED", "Unresolved resources from an earlier source check")
            needed = {"B01": {"cargo", "rustc"}, "B02": {"cargo", "rustc", "cc"},
                      "R05": {"cargo", "rustc"}, "B03": {"cc", "make"}}
            missing = sorted(needed[name] - inputs.tools.keys())
            if missing:
                raise BuildStopped("BLOCKED", "Unavailable source tools " + ", ".join(missing))
            space(name)
            actions[name](current, inputs)

        try:
            stage.run(run)
        except BuildStopped as error:
            if error.status == "ABORTED":
                break
        except Exception as error:
            stage.record.update(status="ERROR", problem=redact(str(error)))
        finally:
            report["retained"].extend(stage.retained)
            if stage.cleanup in {"unknown", "retained"}:
                report["retained"].append({"kind": "workspace", "stage": name})
    issues = [stage for stage in report["stages"] if stage["status"] != "PASS"]
    if issues:
        # Keep verdict precedence and show independent failures together in all three clients.
        priority = ("FAIL", "ERROR", "ABORTED", "BLOCKED")
        issues.sort(key=lambda stage: priority.index(stage["status"]))
        summary = "\n".join(stage["stage"] + " " + stage["problem"] for stage in issues)
        raise BuildStopped(issues[0]["status"], summary)
    report["status"] = "PASS"
