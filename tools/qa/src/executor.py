"""Run one CLI procedure in a child. The host executor owns the verdict and receipt."""

import hashlib
import json
import os
import resource
import signal
import socket
import time

from lurker_lab.common.commands import execute, utc_now
from lurker_lab.common.records import json_bytes, load_json
from .cases import Case, CaseBlocked, CaseFailed, action_steps
from .freebsd.freebsd_reboot_case import RebootCasePending
from .interfaces.terminal import execute_terminal
from .interfaces.terminal_credentials import decode_terminal_credentials, encode_terminal_credentials
from .planning.execution_order import REBOOT_OPERATIONS
from .resources import CaseResources
from .schema import CLEANUP, digest, slug, timestamp


# The private channel carries JSON observations. It never accepts executable objects.
MAX_MESSAGE = 32 * 1024 * 1024
EXIT_GRACE = 5


def send(channel, value):
    data = json.dumps(value, allow_nan=False, separators=(",", ":")).encode() + b"\n"
    if len(data) > MAX_MESSAGE:
        raise ValueError("Case observation exceeds the channel limit")
    channel.sendall(data)


def receive(stream):
    line = stream.readline(MAX_MESSAGE + 1)
    if len(line) > MAX_MESSAGE or not line.endswith(b"\n"):
        raise ValueError("Missing or incomplete case observation")
    return load_json(line)


class Actions(Case):
    """Run product actions. Send observations to the executor in recipe order."""

    def __init__(self, case, channel, stream):
        case.guard()
        self.__dict__.update(vars(case))
        self.__dict__.pop("resources", None)
        self.recipe = case.recipe | {"assertions": action_steps(case.recipe["assertions"])}
        self._recipe_sha256 = hashlib.sha256(json_bytes(self.recipe)).hexdigest()
        self.steps = [{"id": step["id"], "status": step["status"]} for step in case.steps]
        self.channel, self.stream = channel, stream

    def request(self, kind, *values):
        self.guard()
        send(self.channel, [kind, self.cleanup, self.retained, values])
        return receive(self.stream)

    def add_evidence(self, label, value):
        name = self.request("evidence", label, value)
        self.evidence.append(name)
        return name

    def add_log(self, label, data):
        return self.request("log", label, data.decode("utf-8"))

    def check(self, identifier, observed, **facts):
        status = self.request("step", identifier, observed, facts)
        self.steps.append({"id": identifier, "status": status})
        if status == "FAIL":
            self.status = "FAIL"
            raise CaseFailed(identifier)
        return observed

    def block(self, reason, probe=None):
        self.request("block", reason, probe)
        self.status, self.reason = "BLOCKED", reason
        raise CaseBlocked(reason)

    def finish(self):
        raise RuntimeError("Only the host executor can issue a receipt")


def run_child(case, channel, operation):
    with channel.makefile("rb") as stream:
        actions = Actions(case, channel, stream)
        try:
            operation(actions)
            actions.guard()
        except (CaseBlocked, CaseFailed):
            pass
        except RebootCasePending as pending:
            actions.request("reboot", pending.request)
            return
        except BaseException as error:
            actions.request("error", case.error_location(error))
            return
        actions.request("done")


def reap(pid, *, stop):
    """Signal only a direct, unreaped child. Never use a PID from a saved file."""
    for action in (None, signal.SIGTERM, signal.SIGKILL):
        if action is not None:
            try:
                os.kill(pid, action)
            except ProcessLookupError:
                pass
        deadline = time.monotonic() + (0 if stop and action is None else EXIT_GRACE)
        while True:
            child, status = os.waitpid(pid, os.WNOHANG)
            if child:
                return os.waitstatus_to_exitcode(status)
            if time.monotonic() >= deadline:
                break
            time.sleep(0.01)
    return None


def collect(case, channel, resources):
    deadline = timestamp(case.plan["deadline"])
    with channel.makefile("rb") as stream:
        while True:
            remaining = (deadline - utc_now()).total_seconds()
            if remaining <= 0:
                raise TimeoutError("Round deadline reached")
            # The native command has its own limit. Allow its observer to finish.
            channel.settimeout(min(remaining, case.recipe["timeout_seconds"] + 15))
            kind, cleanup, retained, values = receive(stream)
            if cleanup not in CLEANUP or not isinstance(retained, list):
                raise ValueError("Invalid case resource observation")
            if retained[:len(case.retained)] != case.retained:
                raise ValueError("Case discarded an unresolved resource")
            case.cleanup, case.retained = cleanup, retained
            reply = None
            if kind == "step":
                identifier, observed, facts = values
                try:
                    case.check(identifier, observed, **facts)
                except CaseFailed:
                    pass
                reply = case.steps[-1]["status"]
            elif kind == "evidence":
                reply = case.add_evidence(*values)
            elif kind == "log":
                label, data = values
                reply = case.add_log(label, data.encode())
            elif kind == "directories":
                resources.grant(*values)
            elif kind == "private-files":
                resources.private_files(*values)
            elif kind == "isolated-commands":
                reply = resources.isolated_commands()
            elif kind == "bsd-mount":
                reply = resources.bsd_mount(*values)
            elif kind == "vault":
                reply = resources.vault_action(*values)
            elif kind == "storage":
                reply = resources.storage_action(*values)
            elif kind == "directory-source":
                reply = resources.directory_source()
            elif kind == "directory-mount":
                resources.directory_mount(*values)
            elif kind == "directory-state":
                reply = resources.directory_state()
            elif kind == "directory-interrupt":
                reply = resources.interrupt_directory()
            elif kind.startswith("recipient-"):
                reply = resources.recipient(kind, *values)
            elif kind == "block":
                try:
                    case.block(*values)
                except CaseBlocked:
                    pass
            elif kind in {"done", "error", "reboot"}:
                send(channel, None)
                return kind, values
            else:
                raise ValueError("Unknown case observation")
            send(channel, reply)


def command_child(channel, work, deadline):
    """Run the granted commands for an adapter that holds a live native session."""
    with channel.makefile("rb") as stream:
        while True:
            job = receive(stream)
            if job is None:
                return
            argv, cwd, environment, label, limit, control, terminal = job
            args = (argv, cwd, environment, work / slug(label), limit, deadline)
            try:
                if terminal is None:
                    data = bytes.fromhex(control) if control is not None else None
                    result = execute(*args, data, stop_on_timeout=True)
                else:
                    terminal["credentials"] = decode_terminal_credentials(
                        terminal["credentials"], terminal.get("credential_mode"), terminal.get("withhold_output", False))
                    result = execute_terminal(*args, **terminal)
            except Exception as error:
                send(channel, {"error": Case.error_location(error)})
            else:
                send(channel, {"result": result})


def drive_commands(case, channel, operation):
    """Keep native handles in the executor and send only command inputs to the child."""
    with channel.makefile("rb") as stream:
        def run(argv, cwd, environment, root, limit, deadline, control_input=None, **options):
            if root.parent != case.work or deadline != case.plan["deadline"]:
                raise ValueError("The command is outside the case grant")
            terminal = None
            if "credentials" in options:
                terminal = options
                terminal["credentials"] = encode_terminal_credentials(
                    options["credentials"], options.get("credential_mode"), options.get("withhold_output", False))
                terminal["tools_archive"] = str(terminal["tools_archive"])
            control = control_input.hex() if control_input is not None else None
            remaining = (timestamp(deadline) - utc_now()).total_seconds()
            if remaining <= 0:
                raise TimeoutError("The command deadline has passed")
            channel.settimeout(min(limit, remaining) + 15)
            transition = case.resources.session_command(argv)
            try:
                send(channel, [argv, str(cwd), environment, root.name, limit, control, terminal])
                reply = receive(stream)
            except (OSError, ValueError):
                case.retained.append(dict(kind="case-work", operation=str(root), reason="protocol"))
                case.cleanup = "unknown"
                raise
            if "error" in reply:
                case.add_evidence(root.name + "-observer-error", reply["error"])
                raise ValueError("The product action did not return a result")
            result = reply["result"]
            if transition and result["status"] == "completed" and result["exit"] == 0 and not result["retained"]:
                status, session = transition
                case.resources.observe_session(status, session=session)
                case.resources.save('active')
            return result

        case.run_command = run
        try:
            operation(case)
        except (CaseBlocked, CaseFailed):
            pass
        except RebootCasePending as pending:
            return "reboot", [pending.request]
        except Exception as error:
            return "error", [case.error_location(error)]
        finally:
            del case.run_command
            send(channel, None)
    return "done", []


def supervise(case, operation, resources, *, commands=False):
    """The single-threaded Unix worker forks once per active product case."""
    result = None
    parent, child = socket.socketpair()
    with parent, child:
        pid = os.fork()
        if pid == 0:
            try:
                parent.close()
                resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
                if commands:
                    command_child(child, case.work, case.plan["deadline"])
                else:
                    run_child(case, child, operation)
            except BaseException:
                os._exit(1)
            os._exit(0)
        child.close()
        try:
            result = drive_commands(case, parent, operation) if commands else collect(case, parent, resources)
        finally:
            parent.close()
            code = reap(pid, stop=result is None)
            if result is None or code != 0:
                case.cleanup = "unknown"
                if code is None:
                    case.retained.append(dict(kind="case-process", pid=pid, reason="protocol"))
                case.add_evidence("case-process", {"exit": code, "complete": result is not None})
    if code != 0:
        raise RuntimeError("Case process failed")
    return result


def execute_child(case, operation, *, context=None):
    from .operations import DIRECTORY_CASES, PRIVATE_VAULT_CASES, NATIVE_CASES, LINUX_DIRECTORY_REBOOT

    if context is not None and case.recipe["artifact_kind"] == "installed":
        installed = digest(context["state"]["installed"]["sha256"])
        if case.artifact_sha256 not in {None, installed}:
            raise ValueError("Installed product differs from the original checkpoint")
        case.artifact_sha256 = installed
    resources = CaseResources(case, context)
    kind, values = None, None
    reboot = False

    def run_actions(actions, *, commands=False):
        nonlocal kind, values, reboot
        if kind is not None:
            raise ValueError("A case can start only one child per boot")
        kind, values = supervise(case, actions, resources, commands=commands)
        if kind == "error":
            raise CaseFailed("script-error")
        if kind == "reboot":
            if case.recipe["operation"] not in REBOOT_OPERATIONS or case.status != "PASS" or case.retained:
                raise ValueError("Unexpected reboot request")
            reboot = True
        if case.status == "FAIL":
            raise CaseFailed(case.reason)
        if case.status == "BLOCKED":
            raise CaseBlocked(case.reason)

    try:
        operation_id = case.recipe["operation"]
        if (context and context.get("test_in_home") is True and operation_id.startswith("linux-")
                and operation_id in DIRECTORY_CASES | PRIVATE_VAULT_CASES | {LINUX_DIRECTORY_REBOOT, "linux-cross-mode"}):
            resources.home_mount()
        if (operation_id in DIRECTORY_CASES or operation_id in PRIVATE_VAULT_CASES
                or operation_id in NATIVE_CASES and case.planned["host"] != "macos"):
            case.resources = resources
            resources.run_actions = run_actions
            operation(case)
        elif case.recipe.get("cleanup") in {"release-owned-storage", "inventory-unchanged"}:
            case.resources = resources
            resources.helper_sessions()
            run_actions(operation, commands=True)
        else:
            run_actions(operation)
    except CaseFailed:
        if kind != "error":
            raise
    finally:
        resources.finish(complete=kind == "done", reboot=reboot)
    if reboot:
        raise RebootCasePending(values[0])
    if kind == "error":
        case.script_error(values[0])
    elif case.status == "PASS" and len(case.steps) != len(case.recipe["assertions"]):
        raise ValueError("Case ended before all planned steps")
