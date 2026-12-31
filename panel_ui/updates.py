"""Sprawdzanie pakietów bez instalacji lub modyfikowania systemowych indeksów."""
import re
import shutil
from xml.etree import ElementTree

from .linux import MANAGER, RELEASE


def backend(manager):
    if manager == "apt":
        return ["apt", "list", "--upgradable"], "sudo apt update && sudo apt upgrade"
    if manager == "pacman":
        cmd = ["checkupdates"] if shutil.which("checkupdates") and shutil.which("fakeroot") else ["pacman", "-Qu"]
        return cmd, "sudo pacman -Syu"
    if manager == "zypper":
        upgrade = "dup" if "tumbleweed" in RELEASE.get("ID", "") else "update"
        return ["zypper", "--non-interactive", "--no-refresh", "--xmlout", "list-updates"], "sudo zypper " + upgrade
    if manager == "dnf":
        return ["dnf", "check-update", "-q"], "sudo dnf upgrade"
    return [], ""


COMMAND, UPGRADE = backend(MANAGER)
CACHED = bool(COMMAND and COMMAND[0] in ("apt", "pacman", "zypper"))


def parse(tool, code, output, error):
    """False oznacza błąd lub nieznany format, [] to potwierdzony brak aktualizacji."""
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    if tool == "dnf":
        if code not in (0, 100):
            return False
        rows = [line for line in lines if re.fullmatch(r"\S+\.\S+\s+\S+\s+\S+", line)]
        return False if code == 100 and not rows else rows
    if tool == "apt":
        if code or not lines or not lines[0].startswith("Listing") or "E:" in error:
            return False
        rows = []
        for line in lines[1:]:
            m = re.match(r"([^/\s]+)/(\S+)\s+(\S+)\s+\S+", line)
            if not m:
                return False
            rows.append(f"{m[1]} {m[3]} {m[2]}")
        return rows
    if tool in ("pacman", "checkupdates"):
        empty = 2 if tool == "checkupdates" else 1
        if code == empty and not lines and not error.strip():
            return []
        if code or "error:" in error:
            return False
        rows = []
        for line in lines:
            m = re.fullmatch(r"(\S+)\s+\S+\s+->\s+(\S+)(?:\s+.*)?", line)
            if not m:
                return False
            rows.append(f"{m[1]} {m[2]} —")
        return rows
    if tool == "zypper" and code in (0, 100):
        try:
            root = ElementTree.fromstring(output)
            if root.find(".//update-list") is None or root.find(".//message[@type='error']") is not None:
                return False
            return [f"{item.attrib['name']} {item.attrib['edition']} {item.get('repository') or '—'}"
                    for item in root.iter("update")]
        except (KeyError, ElementTree.ParseError):
            return False
    return False
