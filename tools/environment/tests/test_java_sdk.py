from dataclasses import replace
import io
from pathlib import Path
import shutil
import tarfile
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.inventory import load_site
from lurker_lab.common.records import atomic_json, sha256_file
from lurker_lab.environment.java_sdk import MODULES, prepare
from lurker_lab.environment.sdk_inputs import JDK_MINIMUM


JAVA = f'''#!/bin/sh
if [ "$1" = -XshowSettings:properties ]; then
    printf '    java.home = %s\n' "$(dirname "$(dirname "$0")")"
fi
echo 'openjdk version "{JDK_MINIMUM}.0.5.1"'
'''.encode()
JLINK = ('''#!/bin/sh
while [ "$#" -gt 1 ]; do shift; done
mkdir -p "$1/bin"
cat > "$1/bin/java" <<'RUNTIME'
#!/bin/sh
printf '%s\n' ''' + " ".join(MODULES) + '''
RUNTIME
chmod +x "$1/bin/java"
''').encode()
FAIL = b"#!/bin/sh\necho 'JDK runtime file has been modified' >&2\nexit 1\n"
RELEASE = f"jdk-{JDK_MINIMUM}.0.5.1+2"


class JavaSDKTests(unittest.TestCase):
    host = replace(load_site(Path(__file__).resolve().parents[2] / "conf/site.toml.example").hosts["gentoo"], tools={})
    identity = SimpleNamespace(uid=1401)

    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.cache = self.root / "cache"
        self.native = self.root / "native/bin"
        self.native.mkdir(parents=True)
        for name, data in (("java", JAVA), ("javac", JAVA), ("jlink", FAIL)):
            path = self.native / name
            path.write_bytes(data)
            path.chmod(0o755)

    def fixture_archive(self):
        archive = self.root / "sdk.tar.gz"
        with tarfile.open(archive, "w:gz") as output:
            for name, data in (("java", JAVA), ("javac", JAVA), ("jlink", JLINK)):
                member = tarfile.TarInfo(f"{RELEASE}/bin/{name}")
                member.size, member.mode = len(data), 0o755
                output.addfile(member, io.BytesIO(data))
            member = tarfile.TarInfo(f"{RELEASE}/legal/java.base/LICENSE")
            member.size = 6
            output.addfile(member, io.BytesIO(b"notice"))
            member = tarfile.TarInfo(f"{RELEASE}/legal/jdk.net/LICENSE")
            member.type, member.linkname = tarfile.SYMTYPE, "../java.base/LICENSE"
            output.addfile(member)
        source = {"release": RELEASE, "bytes": archive.stat().st_size, "sha256": sha256_file(archive)}
        return archive, source

    def test_managed_jdk_has_functional_proof_and_repeats_without_mutation(self):
        archive, source = self.fixture_archive()
        stale = source | {"release": f"jdk-{JDK_MINIMUM - 1}+1"}
        atomic_json(self.cache / "sdks/java-selected.json", {"schema": 1, "source": stale})

        def fetch(record, directory):
            directory.mkdir(parents=True, mode=0o700)
            destination = directory / record["sha256"]
            shutil.copyfile(archive, destination)
            return destination

        profile = {"tool_search": [str(self.native)]}
        with patch("lurker_lab.environment.java_sdk.java_input", return_value=source) as vendor, \
             patch("lurker_lab.environment.java_sdk.fetch_pinned", side_effect=fetch) as download:
            _, changes, records = prepare(self.host, self.identity, profile, self.cache, self.root, apply=False)
            self.assertEqual((changes, records[0]["status"]), ([], "blocked"))
            vendor.assert_not_called()
            tools, changes, records = prepare(self.host, self.identity, profile, self.cache, self.root, apply=True)
            self.assertEqual((len(changes), records[0]["status"]), (1, "ready"))
            self.assertEqual(changes[0]["before"]["jlink"]["exit"], 1)
            self.assertEqual(records[0]["observed"]["runtime_modules"], sorted(MODULES))
            self.assertEqual(records[0]["observed"]["managed_source"], source)
            self.assertEqual(tools["java"], str(self.cache / "sdks/jdk" / RELEASE / "bin/java"))
            for apply in (True, False):
                self.assertEqual(prepare(self.host, self.identity, profile, self.cache, self.root, apply=apply),
                                 (tools, [], records))
            vendor.assert_called_once()
            download.assert_called_once()

    def test_explicit_java_path_is_authoritative_even_if_it_cannot_link(self):
        choice = str(self.native / "java")
        host = replace(self.host, tools={"java": choice})
        with patch("lurker_lab.environment.java_sdk.java_input") as vendor:
            tools, changes, records = prepare(host, self.identity, {}, self.cache, self.root, apply=True)
            self.assertEqual((tools, changes, records[0]["status"]), ({}, [], "blocked"))
            (self.native / "jlink").write_bytes(JLINK)
            tools, changes, records = prepare(host, self.identity, {}, self.cache, self.root, apply=True)
        vendor.assert_not_called()
        self.assertEqual((tools, changes, records[0]["status"]), ({"java": choice}, [], "ready"))
