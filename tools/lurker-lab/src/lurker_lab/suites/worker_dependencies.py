"""Include the coordinator's pinned, portable renderer in the frozen worker ZIP."""

from base64 import urlsafe_b64encode
import hashlib
from importlib.metadata import distribution
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from lurker_lab.environment.report_runtime import inputs


def include_renderer(path):
    manifest = {}
    pins = inputs()["packages"]
    with ZipFile(path, "a") as archive:
        for name in ("Jinja2", "MarkupSafe"):
            package = distribution(name)
            if package.version != pins[name]["version"]:
                raise ValueError(f"coordinator {name} version differs from the report dependency lock")
            module = name.lower()
            for source in sorted(package.files or ()):
                if source.parts[0] == module and source.suffix == ".py":
                    target = str(source)
                elif source.name == "LICENSE.txt" and source.parts[0].endswith(".dist-info"):
                    target = module + "/LICENSE.txt"
                else:
                    continue
                data = source.read_binary()
                digest = urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
                if not source.hash or source.hash.mode != "sha256" or source.hash.value != digest:
                    raise ValueError(f"coordinator dependency differs from its wheel inventory: {source}")
                manifest[target] = hashlib.sha256(data).hexdigest()
                archive.writestr(ZipInfo(target), data, compress_type=ZIP_DEFLATED)
            for required in ("__init__.py", "LICENSE.txt"):
                archive.getinfo(module + "/" + required)
    return manifest
