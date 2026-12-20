"""Read the installed Arch packages in one pacman call."""

from .packages import command


def inventory():
    output = command(["/usr/bin/pacman", "-Q"]).stdout
    if not output.strip():
        raise ValueError("native pacman package inventory is empty")
    return dict(line.split() for line in output.splitlines())
