"""The host executor checks ordered observations and issues one receipt per case."""

import hashlib
from pathlib import Path
from subprocess import SubprocessError
import time

from lurker_lab.common.records import atomic_bytes, atomic_json, json_bytes, read_json
from lurker_lab.common.source import private_directory
from lurker_lab.common.assertions import compare
from .classification import case_path
from lurker_lab.common.commands import execute, utc_now, utc_text
from .receipts import choice, receipt, step
from .schema import digest, slug
from lurker_lab.suites.interfaces.terminal import execute_terminal
from lurker_lab.suites.interfaces.private_json import execute_private_json


def action_steps(checks):
    return [{"id": check["id"]} for check in checks]


def matches_recipe(case, expected):
    """Check the complete recipe even when the child has only action inputs."""
    if hasattr(type(case), "request"):
        case.guard()
        return hashlib.sha256(json_bytes(expected)).hexdigest() == case.planned["recipe_sha256"]
    return json_bytes(case.recipe) == json_bytes(expected)


class ObserverError(Exception):
    """The observer could not confirm the product outcome."""


def check_observer(result):
    if result["status"] == "observer-timeout" or result.get("protocol_error") == "guardian-exit-failed":
        raise ObserverError(result["status"])


class CaseFailed(Exception):
    """Stop the current case at its first failed comparison."""


class CaseBlocked(Exception):
    """A measured prerequisite prevented execution."""


class RebootCasePending(Exception):
    def __init__(self, request):
        self.request = request
        super().__init__('waiting for coordinator guest reboot')


class Case:
    def __init__(self, plan, planned, recipe, plan_sha256, result_root, work_root, artifact_sha256=None, *, checkpoint=None, aborted=False):
        if hashlib.sha256(json_bytes(recipe)).hexdigest() != planned["recipe_sha256"]:
            raise ValueError("native case recipe differs from its planned digest")
        if [item["id"] for item in recipe["assertions"]] != planned["assertions"]:
            raise ValueError("native case assertions differ from the frozen plan")
        self.plan, self.planned, self.recipe, self.plan_sha256 = plan, planned, recipe, plan_sha256
        self._planned_bytes = json_bytes(planned)
        self._recipe_sha256 = planned["recipe_sha256"]
        result_path, work_path = Path(result_root).resolve(), Path(work_root).resolve()
        if result_path.is_relative_to(work_path) or work_path.is_relative_to(result_path):
            raise ValueError("private case work must be outside the published evidence root")
        self.result_root = private_directory(result_root)
        if (self.result_root / case_path(planned["key"])).exists():
            raise ValueError("case already has a terminal receipt; no replacement is permitted")
        self.prefix = hashlib.sha256(planned["key"].encode()).hexdigest()
        self.work = private_directory(work_root) / self.prefix
        self.started, self.beginning = utc_text(utc_now()), time.monotonic()
        self.elapsed_ms = 0
        self.steps, self.evidence, self.retained = [], [], []
        self.status, self.reason, self.cleanup = "PASS", "ok", "not-needed"
        self.resuming = checkpoint is not None
        self.resources_sha256 = checkpoint.get("resources_sha256") if checkpoint else None
        self.artifact_sha256 = digest(artifact_sha256) if artifact_sha256 is not None else None
        claim = {"key": planned["key"], "plan_sha256": plan_sha256, "recipe_sha256": planned["recipe_sha256"]}
        if aborted or "not_applicable" in recipe.get("parameters", {}):
            if checkpoint is not None:
                raise ValueError("An unstarted case cannot have a checkpoint.")
            self.artifact_sha256 = None
            if "not_applicable" in recipe.get("parameters", {}):
                self.status, self.reason = "NOT APPLICABLE", "configured"
            else:
                self.status, self.reason = "NOT RUN", "round-aborted"
        elif checkpoint is None:
            self.work.mkdir(mode=0o700)
            atomic_json(self.work / "claim.json", claim | {"started": self.started})
        else:
            private_directory(self.work)
            self.started = checkpoint["started"]
            if read_json(self.work / "claim.json") != claim | {"started": self.started}:
                raise ValueError("native case checkpoint does not belong to its original claim")
            self.steps, self.evidence = checkpoint["steps"], checkpoint["evidence"]
            if ([item["id"] for item in self.steps] != planned["assertions"][:len(self.steps)]
                    or any(item["status"] != "PASS" for item in self.steps)):
                raise ValueError("case checkpoint assertions differ from its frozen prefix")
            self.elapsed_ms = checkpoint["elapsed_ms"]
            self.cleanup = checkpoint["cleanup"]
            self.artifact_sha256 = checkpoint["artifact_sha256"]

    def elapsed(self):
        return self.elapsed_ms + max(0, int((time.monotonic() - self.beginning) * 1000))

    def checkpoint(self):
        self.guard()
        if self.status != "PASS" or self.retained:
            raise ValueError("only an owned active case can checkpoint")
        return {"started": self.started, "steps": self.steps, "evidence": self.evidence,
                "elapsed_ms": self.elapsed(), "cleanup": self.cleanup, "artifact_sha256": self.artifact_sha256,
                "resources_sha256": self.resources_sha256}

    def add_evidence(self, label, value):
        name = "evidence/" + self.prefix + "-" + slug(label) + ".json"
        if (self.result_root / name).exists():
            raise ValueError("case evidence label is already published")
        atomic_json(self.result_root / name, value)
        self.evidence.append(name)
        return name

    def add_screenshot(self, label, data):
        from .desktop.screenshots import check_image, image_names

        self.guard()
        name = image_names(self.recipe).get(label)
        if not name or not name.startswith("screenshots/" + self.prefix + "-") or (self.result_root / name).exists():
            raise ValueError("Unknown or duplicate desktop screenshot")
        check_image(data)
        atomic_bytes(self.result_root / name, data)
        self.evidence.append(name)
        return name

    def add_log(self, label, data):
        data.decode("utf-8", errors="strict")
        name = "logs/" + self.prefix + "-" + slug(label) + ".txt"
        if (self.result_root / name).exists():
            raise ValueError("case log label is already published")
        atomic_bytes(self.result_root / name, data)
        return name

    def guard(self):
        if json_bytes(self.planned) != self._planned_bytes or hashlib.sha256(json_bytes(self.recipe)).hexdigest() != self._recipe_sha256:
            raise ValueError("native case changed its frozen recipe or plan binding")

    def check(self, identifier, observed, *, argv=None, exit_value=None, duration_ms=0, log=None, failure_reason="assertion"):
        self.guard()
        if self.status != "PASS" or len(self.steps) >= len(self.recipe["assertions"]):
            raise ValueError("case cannot execute an additional assertion")
        assertion = self.recipe["assertions"][len(self.steps)]
        if identifier != assertion["id"]:
            raise ValueError("native case attempted an assertion out of order")
        choice(failure_reason, {"assertion", "timeout"})
        status = "PASS" if compare(assertion["comparison"], assertion["expected"], observed) else "FAIL"
        if self.retained:
            if status == "PASS":
                raise ValueError("a timed-out native operation cannot produce a passing assertion")
            if any(resource.get("reason", "timeout") == "timeout" for resource in self.retained):
                failure_reason = "timeout"
        observation = {"id": identifier, "argv": argv or [], "exit": exit_value, "duration_ms": duration_ms,
                       "expected": assertion["expected"], "observed": observed, "status": status, "log": log}
        step(observation)
        self.steps.append(observation)
        if status == "FAIL":
            self.status, self.reason = "FAIL", failure_reason
            raise CaseFailed(identifier)
        return observed

    def operation(self, label, argv, cwd, environment, timeout_seconds=None, control_input=None):
        self.guard()
        if self.status != "PASS" or self.retained:
            raise ValueError("case cannot execute after a terminal observation")
        return self._operation(label, argv, cwd, environment, timeout_seconds, control_input)

    def cleanup_operation(self, label, argv, cwd, environment, timeout_seconds=600, control_input=None):
        """Record declared cleanup without extending or replacing the assertion prefix."""
        self.guard()
        if self.status not in {"PASS", "FAIL"} or self.retained:
            raise ValueError("cleanup cannot race a retained process or run after a blocked case")
        if not self.recipe.get("cleanup") or self.recipe["cleanup"] in {"none", "not-needed"}:
            raise ValueError("case recipe does not declare cleanup")
        self.cleanup = "unknown"
        return self._operation("cleanup-" + slug(label), argv, cwd, environment, timeout_seconds, control_input)

    def _operation(self, label, argv, cwd, environment, timeout_seconds, control_input):
        limit = self.recipe["timeout_seconds"] if timeout_seconds is None else min(timeout_seconds, self.recipe["timeout_seconds"])
        owned = hasattr(type(self), "request") or "resources" in vars(self)
        run = vars(self).get("run_command", execute)
        options = {"stop_on_timeout": True} if owned else {}
        if self.plan.get("schema") == 1 and run is execute:
            options["build"] = True  # Historical source controls only.
        result = run(argv, cwd, environment, self.work / slug(label), limit, self.plan["deadline"], control_input,
                     **options)
        self.add_evidence(label + "-command", result)
        log = self.add_log(label, Path(result["log"]).read_bytes())
        if result["retained"]:
            self.cleanup = "unknown"
            self.retained.append({"kind": "process", **result["process"], "operation": str(self.work / label), "reason": "timeout"})
        return result | {"published_log": log}

    def terminal_operation(self, label, argv, cwd, environment, inputs, prompts, credentials, timeout_seconds=None):
        return self._terminal_operation(label, argv, cwd, environment, inputs, prompts, credentials, timeout_seconds, {})

    def private_operation(self, label, argv, cwd, environment, inputs, timeout_seconds=None, *, output_profile=None):
        """Withhold key-file command output; use only the frozen diagnostic literals."""
        return self.private_terminal_operation(label, argv, cwd, environment, inputs, [], [], timeout_seconds,
                                               output_profile=output_profile)

    def private_terminal_operation(self, label, argv, cwd, environment, inputs, prompts, credentials, timeout_seconds=None, *,
                                   storage_context=None, output_profile=None, credential_mode=None, owned_quick_format_image=None):
        """Use the private prompt channel and withhold all native command output."""
        self.guard()
        diagnostics = self.recipe.get('parameters', {}).get('private_diagnostics', {}).get(label, {})
        options={'withhold_output': True, 'diagnostics': diagnostics}
        if output_profile is not None:options['output_profile']=output_profile
        if storage_context is not None:options['storage_context']=storage_context
        if credential_mode is not None:
            if credential_mode != self.recipe.get('parameters', {}).get('terminal_input'):
                raise ValueError('Private terminal input differs from the frozen case')
            options['credential_mode'] = credential_mode
        if owned_quick_format_image is not None:
            if (self.recipe.get('operation') != 'linux-luks-device' or label != 'create'
                    or self.recipe.get('parameters', {}).get('profile', {}).get('backend') != 'veracrypt'):
                raise ValueError('Quick format input requires the frozen owned VeraCrypt device create case')
            options['owned_quick_format_image'] = owned_quick_format_image
        return self._terminal_operation(label, argv, cwd, environment, inputs, prompts, credentials, timeout_seconds,options)

    def cleanup_private_terminal_operation(self, label, argv, cwd, environment, inputs, timeout_seconds=600):
        """Run only a declared credential-free ordinary CLI storage close after failure."""
        from pathlib import PurePosixPath
        self.guard()
        storage_case = (self.recipe.get('operation') in {'cli-storage', 'sqlite-profile', 'linux-ufs1-file',
                                                         'fedora-ufs2-namespace', 'linux-ufs2-namespace', 'linux-storage-reboot',
                                                         'netbsd-storage-reboot', 'openbsd-storage-reboot', 'dragonfly-storage-reboot',
                                                         'openbsd-softraid-metadata', 'dragonfly-luks1-profile'}
                        and self.recipe.get('cleanup') == 'release-owned-storage')
        cli_handoff = (self.recipe.get('id') == 'R06' and self.recipe.get('operation') == 'desktop-storage'
                       and self.recipe.get('parameters', {}).get('frontend') == 'cli-desktop-cli'
                       and self.recipe.get('cleanup') == 'release-desktop-and-owned-storage')
        if (self.status not in {'PASS','FAIL'} or self.retained
                or not (storage_case or cli_handoff)
                or not isinstance(argv,list) or any(not isinstance(value,str) for value in argv)):
            raise ValueError('private terminal cleanup requires its declared ordinary CLI storage close')
        host = self.recipe.get('host')
        sudo_prefix = {'freebsd': '/usr/local/bin', 'dragonflybsd': '/usr/local/bin',
                       'netbsd': '/usr/pkg/bin', 'openbsd': '/usr/local/bin'}.get(host)
        close = argv[3:] if sudo_prefix else argv
        if (len(close)!=3 or close[1]!='close'
                or any(not value.startswith('/') or str(PurePosixPath(value))!=value or '..' in PurePosixPath(value).parts
                       or any(ord(char)<32 for char in value) for value in (close[0],close[2]))
                or close[2]=='/' or PurePosixPath(close[2]).is_relative_to('/dev')):
            raise ValueError('private terminal cleanup requires its declared ordinary CLI storage close')
        if sudo_prefix and (argv[:3] != [sudo_prefix + '/sudo', '-n', '--'] or close[0] != sudo_prefix + '/lurker'):
            raise ValueError('BSD cleanup requires noninteractive sudo and the installed CLI')
        if host in {'freebsd', 'dragonflybsd'}:
            from lurker_lab.common.recipes.pkg_inputs import administrator_file
            if administrator_file(argv[0])[0] != argv[0]:
                raise ValueError('BSD cleanup sudo differs from its administrator path')
        if host == 'netbsd':
            from lurker_lab.suites.netbsd.netbsd_guard import root_path
            if str(root_path(argv[0], single=True)) != argv[0]:
                raise ValueError('NetBSD cleanup sudo differs from its administrator path')
        if host == 'openbsd':
            from lurker_lab.common.openbsd_guard import root_path
            if str(root_path(argv[0], single=True)) != argv[0]:
                raise ValueError('OpenBSD cleanup sudo differs from its administrator path')
        self.cleanup='unknown'
        return self._terminal_operation('cleanup-'+slug(label),argv,cwd,environment,inputs,[],[],timeout_seconds,
                                        {'withhold_output':True,'diagnostics':{}},cleanup=True)

    def private_json_operation(self, label, argv, cwd, environment, inputs, request, timeout_seconds=None, *, helper_admission=None, helper_create=None, helper_open=None):
        """Send a helper request only through private pipes and publish fixed response facts."""
        self.guard()
        if self.status!='PASS' or self.retained:raise ValueError('case cannot launch a private helper after a terminal observation')
        return self._private_json_operation(label,argv,cwd,environment,inputs,request,timeout_seconds,
                                            helper_admission=helper_admission,helper_create=helper_create,helper_open=helper_open)

    def cleanup_private_json_operation(self, label, argv, cwd, environment, inputs, request, timeout_seconds=600, *, helper_admission=None):
        self.guard()
        if (self.status not in {'PASS','FAIL'} or self.retained
                or not self.recipe.get('cleanup') or self.recipe['cleanup'] in {'none','not-needed'}):
            raise ValueError('private helper cleanup requires declared cleanup and no retained process')
        if (not isinstance(request,dict) or request.get('action')!='unmount'
                or set(request)-{'action','privilege_mode','target','tag','volume_type'}):
            raise ValueError('private helper cleanup accepts only an ordinary credential-free unmount')
        self.cleanup='unknown'
        return self._private_json_operation('cleanup-'+slug(label),argv,cwd,environment,inputs,request,timeout_seconds,
                                            helper_admission=helper_admission)

    def _private_json_operation(self, label, argv, cwd, environment, inputs, request, timeout_seconds, *, helper_admission=None, helper_create=None, helper_open=None):
        limit=self.recipe['timeout_seconds'] if timeout_seconds is None else min(timeout_seconds,self.recipe['timeout_seconds'])
        root=self.work/slug(label)
        result=execute_private_json(argv,cwd,environment,root,limit,self.plan['deadline'],request=request,
                                   python=inputs.tools['python'],tools_archive=inputs.tools_archive,tools_sha256=inputs.tools_sha256,
                                   **({'helper_admission':helper_admission} if helper_admission is not None else {}),
                                   **({'helper_create':helper_create} if helper_create is not None else {}),
                                   **({'helper_open':helper_open} if helper_open is not None else {}))
        self.add_evidence(label+'-private-json',result)
        log=self.add_log(label,Path(result['log']).read_bytes())
        if result['retained']:
            self.cleanup='unknown'
            reason='timeout' if result['status'] in {'timeout','observer-timeout'} else 'protocol'
            identities={record['pid']:(kind,record) for kind,record in
                        (('process',result['process']),('private-json-guardian',result['guardian']))}
            self.retained.extend({'kind':kind,**record,'operation':str(root),'reason':reason}
                                 for kind,record in identities.values())
            self.retained.extend({'kind':'native-helper-input',**record,'operation':str(root),'reason':reason}
                                 for record in result.get('helper_input_processes',[]))
            self.retained.extend({'kind':'native-helper-create-observer',**record,'operation':str(root),'reason':reason}
                                 for record in result.get('helper_create_processes',[]))
            self.retained.extend({'kind':'native-helper-open-observer',**record,'operation':str(root),'reason':reason}
                                 for record in result.get('helper_open_processes',[]))
        check_observer(result)
        return result|{'published_log':log}

    def _terminal_operation(self, label, argv, cwd, environment, inputs, prompts, credentials, timeout_seconds, options, *, cleanup=False):
        self.guard()
        if self.status not in ({'PASS','FAIL'} if cleanup else {'PASS'}) or self.retained:
            raise ValueError("case cannot launch a terminal after a terminal observation")
        limit = self.recipe["timeout_seconds"] if timeout_seconds is None else min(timeout_seconds, self.recipe["timeout_seconds"])
        operation_root = self.work / slug(label)
        if hasattr(type(self), "request") or "resources" in vars(self):
            options = options | {"managed": True}
        run = vars(self).get("run_command", execute_terminal)
        result = run(argv, cwd, environment, operation_root, limit, self.plan["deadline"],
                     prompts=prompts, credentials=credentials, python=inputs.tools["python"],
                     tools_archive=inputs.tools_archive, tools_sha256=inputs.tools_sha256, **options)
        self.add_evidence(label + "-terminal", result)
        log = self.add_log(label, Path(result["log"]).read_bytes())
        if result["retained"]:
            self.cleanup = "unknown"
            reason = "timeout" if result["status"] in {"timeout", "observer-timeout"} else "protocol"
            identities = {record["pid"]: (kind, record) for kind, record in
                          (("terminal-guardian", result["guardian"]), ("process", result["process"]))}
            self.retained.extend({"kind": kind, **record, "operation": str(operation_root), "reason": reason}
                                 for kind, record in identities.values())
            self.retained.extend({'kind':'native-loop-proof',**record,'operation':str(operation_root),'reason':reason}
                                 for record in result.get('loop_proof_processes',[]))
        check_observer(result)
        return result | {"published_log": log}

    def command(self, identifier, argv, cwd, environment, *, observe=None, collect=None, control_input=None):
        result = self.operation(identifier, argv, cwd, environment, control_input=control_input)
        if collect is not None:
            collect(result)
        observed = observe(result) if observe is not None and result["status"] == "completed" else result["exit"]
        self.check(identifier, observed, argv=argv, exit_value=result["exit"], duration_ms=result["duration_ms"],
                   log=result["published_log"], failure_reason="timeout" if result["status"] == "timeout" else "assertion")
        return result

    def block(self, reason, probe=None):
        self.guard()
        choice(reason, {"setup", "device", "display", "dependency"})
        if self.status != "PASS" or self.retained:
            raise ValueError("a prerequisite cannot hide an executed failure")
        if probe is not None:
            self.add_evidence("blocked-probe", probe)
        if not self.evidence and not (reason == "dependency" and self.planned["requires"]):
            raise ValueError("blocked case lacks a measured probe or planned dependency")
        self.status, self.reason = "BLOCKED", reason
        raise CaseBlocked(reason)

    def finish(self):
        self.guard()
        if self.retained:
            self.add_evidence("retained-resources", {"resources": self.retained})
        if self.status == "PASS" and self.cleanup in {"unknown", "retained"}:
            if self.plan.get("schema") == 3:
                self.add_evidence("script-error", {"type": "UnconfirmedCleanup", "cleanup": self.cleanup})
                self.status, self.reason = "FAIL", "script-error"
            else:
                self.status, self.reason = "FAIL", "cleanup"
        value = {"schema": 1, "round": self.plan["round"], "host": self.planned["host"], "key": self.planned["key"],
                 "plan_sha256": self.plan_sha256, "recipe_sha256": self.planned["recipe_sha256"],
                 "artifact_sha256": self.artifact_sha256, "status": self.status, "reason": self.reason,
                 "started": None if self.status == "BLOCKED" and not self.steps else self.started,
                 "ended": utc_text(utc_now()), "duration_ms": self.elapsed(),
                 "steps": self.steps, "cleanup": self.cleanup, "evidence": self.evidence}
        exclusion = self.recipe.get("parameters", {}).get("not_applicable")
        if self.status in {"NOT APPLICABLE", "NOT RUN"}:
            value.update(started=None, duration_ms=0)
        receipt(value, self.planned, self.plan, self.plan_sha256, self.recipe["assertions"], exclusion=exclusion)
        if value["status"] == "PASS" and self.recipe["artifact_kind"] != "none" and self.artifact_sha256 is None:
            raise ValueError("passing native case lacks its required artifact identity")
        destination = self.result_root / case_path(self.planned["key"])
        if destination.exists():
            raise ValueError("terminal receipt already exists")
        atomic_json(destination, value)
        return value

    @staticmethod
    def error_location(error):
        """Keep code locations. Exception messages can contain credentials."""
        trace = error.__traceback__
        while trace.tb_next is not None:
            trace = trace.tb_next
        code = trace.tb_frame.f_code
        return {"type": type(error).__name__, "file": Path(code.co_filename).name,
                "function": code.co_name, "line": trace.tb_lineno}

    def script_error(self, location):
        self.guard()
        remaining = self.planned["assertions"][len(self.steps):]
        self.add_evidence("script-error", location | {"next_assertion": remaining[0] if remaining else None})
        if self.cleanup in {"unknown", "retained"} and not self.retained:
            self.retained.append({"kind": "case-work", "operation": str(self.work), "reason": "protocol"})
        if self.status != "FAIL":
            self.status, self.reason = "FAIL", "script-error"

    def run(self, operation, *, report_script_errors=False):
        if self.status in {"NOT APPLICABLE", "NOT RUN"}:
            return self.finish()
        try:
            operation(self)
        except (CaseFailed, CaseBlocked):
            pass
        except (ObserverError, OSError, ValueError, KeyError, TypeError, RuntimeError, SubprocessError) as error:
            if not report_script_errors:
                raise
            self.script_error(self.error_location(error))
        return self.finish()
