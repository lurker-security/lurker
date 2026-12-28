"""Job and connection descriptions for the CLI and terminal dashboard."""

from datetime import datetime

from .jobs import KINDS
from .workspace import TERMINAL

PLATFORMS = {
    "archlinux": "Arch Linux",
    "debian": "Debian",
    "ubuntu": "Ubuntu",
    "fedora": "Fedora",
    "opensuse": "openSUSE",
    "gentoo": "Gentoo",
    "freebsd": "FreeBSD",
    "netbsd": "NetBSD",
    "openbsd": "OpenBSD",
    "dragonflybsd": "DragonFly BSD",
    "macos": "macOS",
}


def address(host):
    login = host["user"] + "@" if host.get("user") else ""
    target = host["ssh"]
    if host.get("port"):
        target = f"[{target}]" if ":" in target else target
        target += ":" + str(host["port"])
    return login + target


def job_details(job, diagnosis="", *, tui=False):
    def local(key):
        return (
            datetime.fromisoformat(job[key]).astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")
            if job[key]
            else "—"
        )

    lines = [
        f"{job['host']}   {KINDS[job['kind']]}   {job['status'].title()}",
        job["detail"],
        *(["", diagnosis] if diagnosis else []),
        "",
        f"SSH target   {address(job)}   ({PLATFORMS[job['platform']]})",
        f"Attempt      {job['attempt']}",
        f"Job ID       {job['id']}",
        f"Run ID       {job['run_id']}",
        f"Submitted    {local('created_at')}",
        f"Started      {local('started_at')}",
        f"Finished     {local('finished_at')}",
        f"Exit code    {job['code'] if job.get('code') is not None else '—'}",
    ]
    if job["retry_of"]:
        lines.append("Retry of     " + job["retry_of"])
    if job["commit"]:
        lines.append("Source       " + job["commit"])
    if job["kind"] != "doctor":
        lines.append("Upgrade      " + ("Yes" if job["upgrade"] else "No"))
    if job.get("can_reconnect"):
        command = "Press Y" if tui else f"Use reconnect {job['id']}"
        lines.append(f"\n{command} to restore controls for the original worker.")
    elif job["lock_retained"] and job["status"] in TERMINAL:
        lines.append("\nA host lock may remain. Check the operation before retrying.")
    if job["status"] in {"pausing", "resuming", "aborting"}:
        lines.append("\nWaiting for the current step to reach a safe checkpoint.")
    return "\n".join(lines)
