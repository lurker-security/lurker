"""Small published releases for offline QA controls."""

from lurker_lab.common.packages import SUFFIX, publish_manifest, target
from lurker_lab.common.records import atomic_bytes, sha256_file
from lurker_lab.common.source import private_directory


BUILD = "build-20261201T120000Z-" + "b" * 32


def release(parent, hosts=()):
    root = private_directory(parent / BUILD)
    records = {}
    for host in hosts:
        path = root / host / ("fixture" + SUFFIX[host])
        atomic_bytes(path, host.encode())
        records[host] = target(host) | dict(version="1", product_commit="c" * 40, bytes=len(host),
                                              sha256=sha256_file(path), path=str(path.relative_to(root)))
    publish_manifest(root, records, plan={"operation": BUILD})
    return root
