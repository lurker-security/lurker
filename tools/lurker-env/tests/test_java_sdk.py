import unittest
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory

from lurker_env.common.inventory import load_site
from lurker_env.environment.java_sdk import MODULES, inspect
from lurker_env.environment.sdk_inputs import JDK_MINIMUM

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


class JavaSDKTests(unittest.TestCase):
    host = replace(load_site(Path(__file__).resolve().parents[1] / "tests/fixtures/local-site.toml").hosts["gentoo"], tools={})

    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.native = self.root / "native/bin"
        self.native.mkdir(parents=True)
        for name, data in (("java", JAVA), ("javac", JAVA), ("jlink", FAIL)):
            path = self.native / name
            path.write_bytes(data)
            path.chmod(0o755)

    def test_explicit_java_path_is_authoritative_even_if_it_cannot_link(self):
        choice = str(self.native / "java")
        host = replace(self.host, tools={"java": choice})
        tools, records = inspect(host, {}, self.root)
        self.assertEqual((tools, records[0]["status"]), ({}, "blocked"))
        (self.native / "jlink").write_bytes(JLINK)
        tools, records = inspect(host, {}, self.root)
        self.assertEqual((tools, records[0]["status"]), ({"java": choice}, "ready"))
