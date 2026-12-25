"""Render one checklist from native observations, before or after setup."""


def requirement(profile, name):
    minimum = profile.get("package_minimums", {}).get(name)
    if minimum:
        return ">= " + minimum
    return "installed"


def describe(observed):
    if not isinstance(observed, dict):
        return str(observed)
    version = observed.get("version")
    first = str(version).splitlines()[0][:100] if version else ""
    return " ".join(str(item) for item in (first, observed.get("path")) if item)


def puffs_settings(values, keys):
    labels = {
        "device_group": "/dev/putter group", "device_mode": "/dev/putter mode",
        "link_group": "/dev/puffs group", "link_mode": "/dev/puffs mode",
        "private_group": "private group", "access_group": "selected group", "login_access": "login access",
        "usermount": "user mounts", "at_boot": "user mounts at boot",
        "sbmax_ready": "socket limit ready", "sbmax_at_boot_ready": "socket limit ready at boot",
    }
    parts = []
    for key in keys:
        value = values.get(key)
        if value is None:
            value = "unset"
        elif isinstance(value, bool):
            value = "yes" if value else "no"
        elif key.endswith("_mode"):
            value = f"{value:04o}"
        parts.append(f"{labels.get(key, key)} {value}")
    return ", ".join(parts)


def checklist(profile, identity, bootstrap, native):
    rows = []

    def add(section, name, required, found, status="ready", action=""):
        rows.append(dict(section=section, name=name, required=required, found=found, status=status, action=action))

    release = identity.get("distribution_release") or identity["release"]
    add("Host", "SSH and sudo", "non-root login, passwordless sudo", identity["system"] + " " + release)
    if bootstrap and "homebrew" in bootstrap:
        brew = bootstrap["homebrew"]
        state = brew["state"]
        if state == "ready":
            add("Host", "Homebrew", "arm64", describe(brew))
        elif state == "absent":
            add("Host", "Homebrew", "arm64", "missing", "missing", "Run apply to install Homebrew.")
        else:
            add("Host", "Homebrew", "arm64", "broken", "blocked", "Repair the installation at /opt/homebrew.")
        if "xcode" in bootstrap and not any(c["id"] == "macos.xcode-tools" for c in (native or {}).get("capabilities", [])):
            xcode = bootstrap["xcode"]
            ready = xcode["ready"] == "yes"
            add("Host", "Xcode tools", "macOS SDK and clang", xcode["developer"] or "missing",
                "ready" if ready else "blocked", "" if ready else "Complete Command Line Tools setup at the Mac console.")
    if bootstrap and "python" in bootstrap:
        for tool, needed in (("python", ">= 3.11"), ("git", "executable")):
            path = bootstrap[tool]
            info = bootstrap.get("interpreter", {}) if tool == "python" else {}
            version = ".".join(map(str, info.get("version", [])))
            add("Host", tool, needed, (version + " " + path).strip() if path else "missing",
                "ready" if path else "missing", "" if path else "Check site tool paths or run apply.")
    elif bootstrap and "xcode" in bootstrap:
        for tool in ("python", "git"):
            add("Host", tool, "executable", "unchecked", "unchecked")
    pending = {row["package"] for row in (native or {}).get("proposed", [])}
    for name in profile["packages"]:
        needed = requirement(profile, name)
        if native is None:
            add("Packages", name, needed, "unchecked", "unchecked")
            continue
        version = native["installed"].get(name)
        if version and name not in pending:
            add("Packages", name, needed, version)
        else:
            add("Packages", name, needed, version or "missing", "incompatible" if version else "missing", "Run apply.")
    if native is None:
        add("Environment", "native checks", "working inspection", "unchecked", "unchecked")
        return rows
    for check in native["capabilities"]:
        name = check["id"]
        if name == "macos.homebrew":
            add("Host", "Homebrew", "arm64", describe(check["observed"]), check["status"], check["action"])
            continue
        expected = check.get("expected", {})
        if name == "setting.netbsd.puffs" and check["status"] == "blocked":
            observed = check["observed"]
            differences = [key for key in expected if observed.get(key) != expected[key]]
            add("System and storage", name, puffs_settings(expected, differences),
                puffs_settings(observed, differences), "blocked", check["action"])
            continue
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
