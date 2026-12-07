"""Check a native upstream hybrid age round trip in an isolated fixture."""

from pathlib import Path
import tempfile

from lurker_lab.common.records import atomic_json
from .probe_commands import ProbeCommands
from .probes import capability, resolve_tool


PAYLOAD = b"Lurker setup capability probe.\nUnicode: Vi\xe1\xbb\x87t Nam.\n"


def hybrid_header(data):
    lines = data.splitlines()
    if not lines or lines[0] != b"age-encryption.org/v1":
        return False
    for line in lines[1:]:
        if line.startswith(b"--- "):
            break
        fields = line.split()
        # https://raw.githubusercontent.com/FiloSottile/age/v1.4.0/pq.go
        if len(fields) == 3 and fields[:2] == [b"->", b"mlkem768x25519"]:
            return True
    return False


def probe(host, environment, journal):
    age = resolve_tool("age", host, environment)
    keygen = resolve_tool("age-keygen", host, environment)
    observed = {"age": age, "age_keygen": keygen, "round_trip": False, "hybrid_stanza": False, "private_identity": False}
    records = []
    if age and keygen:
        with tempfile.TemporaryDirectory(prefix="age-probe-", dir=journal) as directory:
            root = Path(directory)
            trace = ProbeCommands(root, environment)
            source, identity, recipients = root / "source", root / "identity", root / "recipients"
            ciphertext, restored = root / "ciphertext", root / "restored"
            source.write_bytes(PAYLOAD)
            if trace.succeeds("identity", [keygen, "-pq", "-o", identity]):
                observed["private_identity"] = identity.is_file() and identity.stat().st_mode & 0o077 == 0
                public = trace.run("recipient", [keygen, "-y", identity])
                if public is not None and public.returncode == 0 and public.stdout.strip().startswith(b"age1pq1"):
                    recipients.write_bytes(public.stdout)
                    if trace.succeeds("encrypt", [age, "-R", recipients, "-o", ciphertext, source]):
                        with ciphertext.open("rb") as incoming:
                            observed["hybrid_stanza"] = hybrid_header(incoming.read(4096))
                        if trace.succeeds("decrypt", [age, "-d", "-i", identity, "-o", restored, ciphertext]):
                            observed["round_trip"] = restored.read_bytes() == PAYLOAD
            records = trace.records
    expected = {"round_trip": True, "hybrid_stanza": True, "private_identity": True}
    ready = all(observed[name] == value for name, value in expected.items())
    atomic_json(Path(journal) / "age-probe.json", {"schema": 1, "observed": observed, "commands": records})
    return capability("file.age-pq", expected, observed, ready,
                      "Install compatible upstream age tools and repeat the isolated hybrid recipient probe.")
