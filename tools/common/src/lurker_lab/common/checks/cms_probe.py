"""Check matching libcrypto and native CMS ML-KEM recipient operations."""

import json
from pathlib import Path
import re
import tempfile

from lurker_lab.common.records import atomic_json
from .age_probe import PAYLOAD
from .probe_commands import ProbeCommands
from .probes import capability, resolve_tool


LIBRARY_CHILD = "import sys; sys.path.insert(0,sys.argv.pop(1)); from lurker_lab.common.checks.cms_library_probe import main; raise SystemExit(main())"


def libraries(executable, trace):
    prefix = Path(executable).resolve().parent.parent
    directories = [prefix / "lib", prefix / "lib64"]
    if prefix == Path("/usr"):
        directories.append(Path("/lib"))
    result = trace.run("modules-directory", [executable, "info", "-modulesdir"])
    if result is not None and result.returncode == 0:
        directory = Path(result.stdout.decode().strip())
        if directory.is_absolute():
            directories = [directory.parent, directory.parent.parent, *directories]
    paths = {}
    for directory in directories:
        for path in sorted(directory.glob("libcrypto.*")):
            if re.fullmatch(r"libcrypto(?:\.so(?:\.[0-9]+)*|(?:\.[0-9]+)*\.dylib)", path.name) and path.is_file():
                paths[path.resolve()] = None
    return list(paths)


def openssl_version(description):
    fields = description.split()
    if len(fields) >= 2 and fields[0] == "OpenSSL":
        major = fields[1].split(".")[0]
        if major.isdecimal() and int(major) >= 3:
            return fields[1]
    return None


def probe(host, environment, journal):
    executable = resolve_tool("openssl", host, environment)
    selected_library = None
    recipient_results = []
    records = []
    if executable:
        env = environment | {"OPENSSL_CONF": "/dev/null"}
        for name in ("OPENSSL_MODULES", "LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH"):
            env.pop(name, None)
        with tempfile.TemporaryDirectory(prefix="cms-probe-", dir=journal) as directory:
            root = Path(directory)
            trace = ProbeCommands(root, env)
            result = trace.run("version", [executable, "version"])
            version = openssl_version(result.stdout.decode()) if result is not None and result.returncode == 0 else None
            if version:
                import_root = str(Path(__file__).parents[3])
                for index, path in enumerate(libraries(executable, trace)):
                    result = trace.run("library-" + str(index), [host.tools["python"], "-c", LIBRARY_CHILD, import_root, path, version])
                    if result is not None and result.returncode == 0:
                        selected_library = json.loads(result.stdout)
                        break
            help_result = trace.run("cms-options", [executable, "cms", "-help"])
            kem = help_result is not None and help_result.returncode == 0 and b"-recip_kdf" in help_result.stdout + help_result.stderr
            source = root / "source"
            source.write_bytes(PAYLOAD)
            ca_ready = selected_library is not None and kem and trace.succeeds("ca", [executable, "req", "-new", "-x509", "-newkey", "ML-DSA-65",
                                                                                      "-noenc", "-subj", "/CN=Lurker setup probe", "-days", "1",
                                                                                      "-keyout", root / "ca.key", "-out", root / "ca.crt"])
            for serial, size in enumerate((768, 1024), 1):
                algorithm = "ML-KEM-" + str(size)
                observed = {"path": executable, "algorithm": algorithm, "cms_kdf_option": kem,
                            "round_trip": False, "private_keys": False}
                key, public, certificate = root / (str(size) + ".key"), root / (str(size) + ".pub"), root / (str(size) + ".crt")
                ciphertext, restored = root / (str(size) + ".cms"), root / (str(size) + ".restored")
                if ca_ready:
                    commands = [
                        ("key", ["genpkey", "-algorithm", algorithm, "-out", key]),
                        ("public", ["pkey", "-in", key, "-pubout", "-out", public]),
                        ("certificate", ["x509", "-new", "-force_pubkey", public, "-subj", "/CN=Lurker recipient probe",
                                         "-CA", root / "ca.crt", "-CAkey", root / "ca.key", "-set_serial", str(serial), "-out", certificate]),
                        ("encrypt", ["cms", "-encrypt", "-binary", "-aes-256-gcm", "-in", source, "-out", ciphertext, "-outform", "DER", certificate]),
                        ("decrypt", ["cms", "-decrypt", "-binary", "-inform", "DER", "-in", ciphertext, "-out", restored, "-inkey", key, "-recip", certificate]),
                    ]
                    if all(trace.succeeds(str(size) + "-" + name, [executable, *argv]) for name, argv in commands):
                        observed["round_trip"] = restored.read_bytes() == PAYLOAD
                        observed["private_keys"] = all(path.stat().st_mode & 0o077 == 0 for path in (key, root / "ca.key"))
                recipient_results.append(capability("file.cms-mlkem-" + str(size), {"round_trip": True, "private_keys": True}, observed,
                                                    observed["round_trip"] and observed["private_keys"],
                                                    "Select OpenSSL 3.6 or later with working CMS ML-KEM recipient operations."))
            records = trace.records
    if not recipient_results:
        for size in (768, 1024):
            recipient_results.append(capability("file.cms-mlkem-" + str(size), {"round_trip": True}, {"path": executable}, False,
                                                "Install a compatible OpenSSL executable and matching libcrypto."))
    shared = capability("file.cms-shared", {"round_trip": True, "aes_256_gcm": True}, {"executable": executable, "library": selected_library},
                        selected_library is not None, "Install a matching OpenSSL and libcrypto with the required CMS APIs.")
    atomic_json(Path(journal) / "cms-probe.json", {"schema": 1, "shared": shared, "recipients": recipient_results, "commands": records})
    return [shared, *recipient_results]
