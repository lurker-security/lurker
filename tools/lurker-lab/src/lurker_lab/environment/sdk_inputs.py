"""Resolve vendor SDK inputs once and retain their exact byte identities."""

import hashlib
import json
import re
import tomllib
from urllib.parse import urlsplit

from lurker_lab.common.downloads import https_bytes


def metadata(url):
    raw = https_bytes(url)
    return raw, {"url": url, "sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw)}


def version(value):
    if not re.fullmatch(r"\d+[.]\d+[.]\d+", value):
        raise ValueError("vendor did not supply a stable release version")
    return value


def uv_input(identity):
    raw, origin = metadata("https://pypi.org/pypi/uv/json")
    data = json.loads(raw)
    release = version(data["info"]["version"])
    tags = {("Linux", "x86_64"): "manylinux_2_17_x86_64",
            ("Darwin", "arm64"): "macosx_11_0_arm64"}
    tag = tags[(identity.system, identity.architecture)]
    matches = [item for item in data["urls"] if item["filename"].endswith(".whl")
               and tag in item["filename"] and not item["yanked"]]
    if len(matches) != 1:
        raise ValueError("vendor has no unique uv wheel for the native platform")
    item = matches[0]
    if urlsplit(item["url"]).hostname != "files.pythonhosted.org":
        raise ValueError("unexpected uv distribution host")
    return {"version": release, "url": item["url"], "sha256": item["digests"]["sha256"],
            "bytes": item["size"], "metadata": origin}


def go_input(identity):
    raw, origin = metadata("https://go.dev/dl/?mode=json")
    system = {"Linux": "linux", "Darwin": "darwin", "FreeBSD": "freebsd", "DragonFly": "dragonfly"}[identity.system]
    arch = {"x86_64": "amd64", "amd64": "amd64", "arm64": "arm64"}[identity.architecture]
    for release in json.loads(raw):
        if not release["stable"]:
            continue
        selected = version(release["version"].removeprefix("go"))
        for item in release["files"]:
            if (item["os"], item["arch"], item["kind"]) == (system, arch, "archive"):
                filename = item["filename"]
                if not re.fullmatch(r"go[0-9.]+[.][a-z]+-[a-z0-9]+[.]tar[.]gz", filename):
                    raise ValueError("invalid vendor Go archive name")
                return {"version": selected, "url": "https://go.dev/dl/" + filename,
                        "sha256": item["sha256"], "bytes": item["size"], "metadata": origin}
    raise ValueError("vendor has no stable Go archive for the native platform")


def rust_input(identity):
    raw, origin = metadata("https://static.rust-lang.org/dist/channel-rust-stable.toml")
    checksum = https_bytes(origin["url"] + ".sha256").decode().split()[0]
    if origin["sha256"] != checksum:
        raise ValueError("Rust channel manifest digest mismatch")
    manifest = tomllib.loads(raw.decode())
    release = version(manifest["pkg"]["rust"]["version"].split()[0])
    triple = {("Linux", "x86_64"): "x86_64-unknown-linux-gnu",
              ("Darwin", "arm64"): "aarch64-apple-darwin",
              ("FreeBSD", "amd64"): "x86_64-unknown-freebsd",
              ("NetBSD", "amd64"): "x86_64-unknown-netbsd"}[(identity.system, identity.architecture)]
    if not manifest["pkg"]["rust"]["target"][triple]["available"]:
        raise ValueError("stable Rust is unavailable on the native platform")
    raw, installer_origin = metadata("https://static.rust-lang.org/rustup/release-stable.toml")
    installer_version = version(tomllib.loads(raw.decode())["version"])
    url = f"https://static.rust-lang.org/rustup/archive/{installer_version}/{triple}/rustup-init"
    digest = https_bytes(url + ".sha256").decode().split()[0]
    if not re.fullmatch(r"[a-f0-9]{64}", digest):
        raise ValueError("invalid rustup installer digest")
    return {"version": release, "target": triple, "metadata": origin,
            "installer": {"version": installer_version, "url": url, "sha256": digest,
                          "metadata": installer_origin}}
