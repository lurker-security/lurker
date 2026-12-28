"""Map the release inputs to each platform's VeraCrypt source records."""


def _engine(data):
    engine = data["veracrypt"]
    return {"url": f"https://codeload.github.com/{engine['repository']}/tar.gz/{engine['revision']}",
            "sha256": engine["sha256"]}


def bsd_sources(data):
    wx = data["wxwidgets"]
    return {
        "veracrypt": _engine(data) | {"revision": data["veracrypt"]["revision"]},
        "wxwidgets": {"url": wx["bsd_url"], "revision": "v" + wx["version"], "sha256": wx["bsd_sha256"]},
        "libiconv": data["libiconv"],
    }


def macos_sources(data):
    wx = data["wxwidgets"]
    return {"veracrypt": _engine(data), "wxwidgets": {"url": wx["url"], "sha256": wx["sha256"]}}
