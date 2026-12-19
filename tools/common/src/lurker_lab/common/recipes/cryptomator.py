"""Names of the Java artifacts selected by Cryptomator's POM and runtime lock."""

import re
import xml.etree.ElementTree as ET


def jar(lock, artifact):
    pattern = re.compile(re.escape(artifact) + r"-[0-9][A-Za-z0-9_.+-]*\.jar")
    matches = [name for name in lock["sha256"] if pattern.fullmatch(name)]
    if len(matches) != 1:
        raise ValueError("Expected one locked Cryptomator dependency: " + artifact)
    return matches[0]


def version(lock, artifact):
    return jar(lock, artifact).removeprefix(artifact + "-").removesuffix(".jar")


def patch_inputs(lock, artifact):
    """Pair the source classifier with its locked binary JAR."""
    return f"org.cryptomator:{artifact}:{version(lock, artifact)}:jar:sources", jar(lock, artifact)


def bindings(lock):
    return jar(lock, "jfuse-api"), jar(lock, "fuse-nio-adapter")


def provider(lock, platform):
    return f"jfuse-{platform}-{version(lock, 'jfuse-api')}.jar"


def helper_jar(project):
    pom = ET.parse(project / "pom.xml")
    version = pom.findtext("{*}version")
    if not re.fullmatch(r"[0-9][A-Za-z0-9_.+-]*", version or ""):
        raise ValueError("Invalid Cryptomator helper version in pom.xml")
    return f"lurker-cryptomator-{version}.jar"


def build_settings(project):
    pom = ET.parse(project / "pom.xml")
    properties = pom.find("{*}properties")
    return properties.findtext("{*}maven.compiler.release"), properties.findtext("{*}project.build.outputTimestamp")
