"""Product names and full native backend sets for release qualification."""

PRODUCTS = ["lurker", "lurker-desktop", "lurker-helper"]
LINUX = {"archlinux", "debian", "ubuntu", "fedora", "opensuse", "gentoo"}
BACKENDS = {
    "linux": ["luks", "luks1", "veracrypt", "gocryptfs", "cryfs", "cryptomator"],
    "freebsd": ["geli", "pefs", "veracrypt", "gocryptfs", "cryfs", "cryptomator"],
    "netbsd": ["cgd", "cryfs"], "openbsd": ["softraid", "raid1c", "veracrypt", "cryfs"],
    "dragonflybsd": ["luks1", "veracrypt", "gocryptfs", "cryfs", "cryptomator"],
    "macos": ["apple", "apfs", "veracrypt", "gocryptfs", "cryfs", "cryptomator"],
}
