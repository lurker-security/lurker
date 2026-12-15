"""Render one checklist from native observations, before or after setup."""

from .packages import satisfies


def requirement(profile, name):
    minimum = profile.get("package_minimums", {}).get(name)
    pin = profile.get("package_pins", {}).get(name)
    if minimum:
        return ">= " + minimum
    if pin:
        return "= " + pin
    return "installed"


def describe(observed):
    if not isinstance(observed, dict):
        return str(observed)
    version = observed.get("version")
    first = str(version).splitlines()[0][:100] if version else ""
    return " ".join(str(item) for item in (first, observed.get("path")) if item)


def checklist(profile, identity, bootstrap, native):
    rows = []

    def add(section, name, required, found, status="ready", action=""):
        rows.append(dict(section=section, name=name, required=required, found=found, status=status, action=action))

    release = identity.get("distribution_release") or identity["release"]
    add("Host", "SSH and sudo", "non-root login, passwordless sudo", identity["system"] + " " + release)
    if bootstrap is not None:
        for tool, needed in (("python", ">= 3.11"), ("git", "executable")):
            path = bootstrap[tool]
            info = bootstrap.get("interpreter", {}) if tool == "python" else {}
            version = ".".join(map(str, info.get("version", [])))
            add("Host", tool, needed, (version + " " + path).strip() if path else "missing",
                "ready" if path else "missing", "" if path else "Check site tool paths or run apply.")
    for name in profile["packages"]:
        needed = requirement(profile, name)
        if native is None:
            add("Packages", name, needed, "unchecked", "unchecked")
            continue
        version = native["installed"].get(name)
        alternative = native.get("providers", {}).get(name)
        if alternative:
            add("Packages", name, "provided by", describe(alternative))
        elif satisfies(profile, name, version):
            add("Packages", name, needed, version)
        else:
            add("Packages", name, needed, version or "missing", "incompatible" if version else "missing",
                "Run apply to request a compatible package.")
    if native is None:
        add("Environment", "native checks", "working inspection", "unchecked", "unchecked")
        return rows
    for check in native["capabilities"]:
        name = check["id"]
        expected = check.get("expected", {})
        minimum = None
        if isinstance(expected, dict):
            minimum = expected.get("minimum_major") or expected.get("minimum_version")
        section = "Tools"
        if name.startswith(("host.", "setting.", "kernel.", "fuse.")):
            section = "System and storage"
        elif name.startswith(("file.", "cms.", "gnupg.")):
            section = "Encryption"
        elif name.startswith(("development.", "tools.", "runtime.")):
            section = "Workspace"
        elif name.startswith(("macos.", "desktop.")):
            section = "Desktop"
        elif name.startswith(("headers.", "build.", "packaging.")):
            section = "Build and packaging"
        add(section, name, ">= " + str(minimum) if minimum else "functional",
            describe(check.get("observed", {})) or check["status"], check["status"], check.get("action", ""))
    return rows


def display(name, record):
    print(f"\n{name}  {record['status'].upper()}")
    if record.get("reason"):
        print("  [ ] " + record["reason"])
    rows = record.get("checks", [])
    for section in dict.fromkeys(row["section"] for row in rows):
        print("  " + section)
        for row in rows:
            if row["section"] != section:
                continue
            tick = {"ready": "x", "unchecked": "?"}.get(row["status"], " ")
            action = "  " + row["action"] if row["action"] else ""
            print(f"    [{tick}] {row['name']}  {row['required']}  |  {row['found']}{action}")
    if rows:
        ready = sum(row["status"] == "ready" for row in rows)
        print(f"  {ready}/{len(rows)} checks ready")
