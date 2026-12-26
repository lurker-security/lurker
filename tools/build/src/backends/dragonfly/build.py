#!/usr/bin/env python3
"""Build reviewed native Go bindings and adopted-FD adapter; no mount in this recipe."""
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[4] / "common/src"))
from lurker_lab.common.dragonfly_recipe import FOLDERS, GO_MINIMUM, go_tool, native_go


NATIVE = Path(__file__).resolve().parents[5] / "lurker/native/folder/gocryptfs/dragonfly"
ADAPTER_TESTS = (
    "TestNativeReadlinkAndTimes",
    "TestNativeDirectoryCookies",
    "TestNativeDirentBoundsAndWireSizes",
    "TestUnsupportedOperationsRemainErrors",
    "TestNativeInitProtocol",
    "TestNativePaddedWriteProtocol",
    "TestNativeWriteErrorProtocol",
    "TestNativeTransportRefusesOrdinaryMountsAndUnrelatedDescriptors",
    "TestNativeStatfsPageUnits",
)
TEST_OUTCOMES = {"pass": 0, "fail": 1, "skip": None}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def native_test_results(log):
    results = {name: {"name": name, "outcome": "missing", "exit": None} for name in ADAPTER_TESTS}
    started = set()
    for line in log:
        event = json.loads(line)
        name, action = event.get("Test"), event.get("Action")
        if name is None or action not in ("run", *TEST_OUTCOMES):
            continue
        if name not in results or results[name]["outcome"] != "missing":
            raise ValueError(f"unexpected or repeated native adapter result: {name}")
        if action == "run":
            if name in started:
                raise ValueError(f"native adapter test started twice: {name}")
            started.add(name)
        elif name not in started:
            raise ValueError(f"native adapter result has no start: {name}")
        else:
            results[name].update(outcome=action, exit=TEST_OUTCOMES[action])
    return list(results.values())


def root_mount_evidence(mount_lines, native_rows):
    root = [row for row in (line.split() for line in mount_lines) if len(row) >= 4 and row[1] == "/"]
    observed = [row for row in native_rows if row["target"] == "/"]
    if len(root) != 1 or len(observed) != 1:
        raise RuntimeError("native control requires one observed root mount")
    source, target, filesystem, flags = root[0][:4]
    access = set(flags.split(",")) & {"ro", "rw"}
    expected = {"source": source, "target": target, "filesystem": filesystem, "readonly": access == {"ro"}}
    if len(access) != 1 or any(observed[0].get(key) != value for key, value in expected.items()):
        raise RuntimeError("native cached root mount differs from mount -p")
    return expected


def main():
    if platform.system() != "DragonFly" or platform.machine() != "x86_64" or os.getuid() != os.geteuid() or os.getuid() == 0:
        raise RuntimeError("native unprivileged DragonFly build required")
    base = Path(os.environ["LURKER_NATIVE_CACHE_DIR"]) / "go-inputs"
    pristine = base / "sources"
    original = base / "manifests"
    job = Path(os.environ["LURKER_TEST_JOB_DIR"])
    # The runner source lives in a ~1 GiB tmpfs. Put copies, compiler temporary
    # files and the linked executable on measured persistent cache storage.
    work = Path(os.environ["LURKER_NATIVE_CACHE_DIR"]) / ("native-go-" + job.name)
    work.mkdir(mode=0o700)
    result = {"source": os.environ["LURKER_TEST_SOURCE_COMMIT"], "uid": os.getuid(),
              "started": time.time(), "status": "running", "commands": [], "inputs": {},
              "scope": "native compatibility and upstream adopted-FD style; no custom broker/allocator/close protocol, live mount or product admission"}
    env = os.environ | {"GOTOOLCHAIN": "local", "GOTELEMETRY": "off", "GOENV": "off",
                        "GOPROXY": "off", "GOSUMDB": "off", "CGO_ENABLED": "0",
                        "GOMAXPROCS": "1", "GOCACHE": str(base / "go-native-cache/build"),
                        "GOMODCACHE": str(base / "go-native-cache/mod"), "TMPDIR": str(work)}
    go = go_tool()
    gofmt = go.with_name("gofmt")

    def run(argv, cwd=work, timeout=300, expected=0):
        name = "command-%02d.log" % len(result["commands"])
        record = {"argv": list(map(str, argv)), "cwd": str(cwd), "log": name}
        result["commands"].append(record)
        with (work / name).open("wb") as output:
            p = subprocess.run(record["argv"], cwd=cwd, env=env, stdout=output,
                               stderr=subprocess.STDOUT, timeout=timeout)
        record.update(exit=p.returncode, log_sha256=digest(work / name))
        if expected is not None and p.returncode != expected:
            raise RuntimeError(f"command failed ({p.returncode}): {work / name}")
        return record

    try:
        version = run([go, "version"])
        result["go_version"] = (work / version["log"]).read_text().strip()
        if not native_go(result["go_version"]):
            raise RuntimeError(f"Select native Go {GO_MINIMUM} or newer")
        run(["/sbin/sysctl", "-n", "kern.boottime"])
        result["boot"] = (work / result["commands"][-1]["log"]).read_text().strip()
        result["kernel_sha256"] = digest(Path("/boot/kernel/kernel"))
        result["free_bytes"] = {str(p): shutil.disk_usage(p).free for p in [work, base, pristine]}
        if min(result["free_bytes"].values()) < 1024 ** 3:
            raise RuntimeError("less than 1 GiB free on build/cache/pristine storage")
        for component, manifest in [("engine", "engine-original-files.json"),
                                    ("go-fuse", "go-fuse-original-files.json")]:
            rows = json.loads((original / manifest).read_text())
            root = pristine / component
            expected = {r["path"] for r in rows}
            actual = {str(p.relative_to(root)) for p in root.rglob("*") if p.is_file()}
            if actual != expected:
                raise RuntimeError("pristine inventory differs: " + component)
            for row in rows:
                path = root / row["path"]
                if path.is_symlink() or digest(path) != row["sha256"]:
                    raise RuntimeError("pristine bytes differ: " + str(path))
            result["inputs"][manifest] = digest(original / manifest)
            shutil.copytree(root, work / component)
        for component, patch in [("go-fuse", "go-fuse.patch"), ("engine", "gocryptfs.patch")]:
            patch = NATIVE / patch
            result["inputs"][patch.name] = digest(patch)
            if component == "engine":
                run(["git", "apply", "--whitespace=nowarn", patch], work / component)
            else:
                run(["patch", "--batch", "--fuzz=0", "-p1", "-i", patch], work / component)
            changed = [line[6:] for line in patch.read_text().splitlines() if line.startswith("+++ b/")]
            run([gofmt, "-w", *changed], work / component)
        mod = work / "engine.mod"
        mod.write_text((work / "engine/go.mod").read_text() +
                       "\nreplace github.com/hanwen/go-fuse/v2 => " + str(work / "go-fuse") + "\n")
        (work / "engine.sum").write_bytes((work / "engine/go.sum").read_bytes())
        run([go, "build", "-p", "1", "-mod=readonly", "-modfile=" + str(mod),
             "-tags=without_openssl", "-trimpath",
             "-ldflags=-X main.GitVersion=" + FOLDERS["gocryptfs"]["version"],
             "-o", work / "gocryptfs", "."], work / "engine", 600)
        result["binary_sha256"] = digest(work / "gocryptfs")
        run([work / "gocryptfs", "-version"])
        probe = NATIVE / "abi-probe.c"
        frozen = json.loads((original / "inputs.json").read_text())
        header = original / "headers/fuse_abi.h"
        include = work / "include"
        frozen_header = include / "vfs/fuse/fuse_abi.h"
        frozen_header.parent.mkdir(parents=True)
        shutil.copyfile(header, frozen_header)
        result["inputs"]["fuse_abi.h"] = digest(frozen_header)
        if result["inputs"]["fuse_abi.h"] != frozen["wire_header_sha256"]:
            raise RuntimeError("DragonFly wire header changed after the native ABI probe")
        run(["cc", "-Wall", "-Wextra", "-Werror", "-I" + str(include),
             probe, "-o", work / "abi-probe"])
        run([work / "abi-probe"])
        abi = json.loads((work / result["commands"][-1]["log"]).read_text())
        if abi != json.loads((original / "native-abi.json").read_text()):
            raise RuntimeError("native ABI differs from the verified input manifest")
        run(["cc", "-Wall", "-Wextra", "-Werror", NATIVE / "time-control.c",
             "-o", work / "time-control"])
        env["DF_TIME_CONTROL"] = str(work / "time-control")
        check = work / "engine/internal/dragonflycheck"
        check.mkdir()
        shutil.copyfile(NATIVE / "adapter_test.go", check / "adapter_test.go")
        selection = "^(" + "|".join(ADAPTER_TESTS) + ")$"
        tests = run([go, "test", "-p", "1", "-json", "-count=1", "-mod=readonly", "-modfile=" + str(mod),
                     "-tags=without_openssl", "-run", selection, "./internal/dragonflycheck"],
                    work / "engine", expected=None)
        with (work / tests["log"]).open() as log:
            result["native_tests"] = native_test_results(log)
        result["native_test_counts"] = {
            action: sum(item["outcome"] == action for item in result["native_tests"])
            for action in TEST_OUTCOMES
        }
        if tests["exit"] != 0 or not all(item["exit"] == 0 for item in result["native_tests"]):
            raise RuntimeError("one or more required native adapter tests did not pass")
        native_source = NATIVE / "native.c"
        native = work / "lurker-dragonfly-native"
        result["inputs"]["native.c"] = digest(native_source)
        for header in ["/usr/include/vfs/fuse/fuse_mount.h", "/usr/include/sys/user.h"]:
            result["inputs"][header] = digest(Path(header))
        run(["cc", "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", native_source, "-o", native])
        run([native, "--version"])
        root_mount = run(["/sbin/mount", "-p"])
        native_mounts = run([native, "mounts"])
        result["root_mount"] = root_mount_evidence((work / root_mount["log"]).read_text().splitlines(),
                                                  json.loads((work / native_mounts["log"]).read_text()))

        run([native, "process", str(os.getpid())])
        observed = json.loads((work / result["commands"][-1]["log"]).read_text())
        if observed["pid"] != os.getpid() or observed["uid"] != os.getuid() or observed["zombie"]:
            raise RuntimeError("native caller process observation differs")
        child = os.fork()
        if child == 0:
            os._exit(7)
        try:
            for _ in range(20):
                run([native, "process", str(child)])
                observed = json.loads((work / result["commands"][-1]["log"]).read_text())
                if observed.get("zombie"):
                    break
                time.sleep(0.01)
            if not observed.get("zombie") or observed["ppid"] != os.getpid():
                raise RuntimeError("unreaped native process was mistaken for absence")
        finally:
            reaped, status = os.waitpid(child, 0)
            if reaped != child or os.waitstatus_to_exitcode(status) != 7:
                raise RuntimeError("owned dummy child wait differs")
        run([native, "process", str(child)])
        if json.loads((work / result["commands"][-1]["log"]).read_text()) != {"absent": True}:
            raise RuntimeError("reaped native process still reported present")
        run([native, "mount", "3", "4", str(os.getuid())], expected=77)
        run([native, "unmount", "0000000000000000", "3", "target"], expected=77)
        result["native_helper_sha256"] = digest(native)
        result["native_helper_controls"] = {"caller": True, "unreaped_child": True,
            "reaped_child": True, "unprivileged_mutations_refused": True}
        result["status"] = "compiled-native-controls-passed-no-live-mount"
    except Exception as error:
        result.update(status="failed", error=str(error))
    finally:
        result["finished"] = time.time()
        temp = work / "result.json.tmp"
        temp.write_text(json.dumps(result, indent=2) + "\n")
        temp.replace(work / "result.json")
    print(json.dumps({"status": result["status"], "result": str(work / "result.json")}))
    return result["status"] == "failed"


if __name__ == "__main__":
    raise SystemExit(main())
