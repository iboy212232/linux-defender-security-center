"""Lokalne ustawienia dystrybucji. Bez uruchamiania poleceń podczas importu."""
from pathlib import Path
import platform
import re
import shutil


def family(info):
    for name in [info.get("ID"), *info.get("ID_LIKE", "").split()]:
        if name in ("debian", "ubuntu", "linuxmint", "pop", "raspbian"):
            return "apt"
        if name in ("arch", "manjaro", "endeavouros"):
            return "pacman"
        if name == "suse" or (name or "").startswith("opensuse"):
            return "zypper"
        if name in ("fedora", "rhel", "centos", "rocky", "almalinux"):
            return "dnf"
    return next((name for name in ("apt", "dnf", "pacman", "zypper") if shutil.which(name)), "")


try:
    RELEASE = platform.freedesktop_os_release()
except OSError:
    RELEASE = {}
MANAGER = family(RELEASE)


def unit(*names):
    for name in names:
        filename = name if name.endswith((".socket", ".timer")) else name + ".service"
        if any((Path(base) / filename).is_file() for base in (
                "/etc/systemd/system", "/run/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system")):
            return name
    return names[0]


def paths(manager):
    fedora = ("/etc/clamd.d/scan.conf", "/etc/clamd.d/backups", "clamd@scan")
    common = ("/etc/clamav/clamd.conf", "/etc/clamav/panel-backups", "clamav-daemon")
    suse = ("/etc/clamd.conf", "/etc/clamav-panel/backups", "clamd")
    choices = {"dnf": [fedora, common, suse], "zypper": [suse, common, fedora]}.get(
        manager, [common, suse, fedora])
    return next((item for item in choices if Path(item[0]).is_file()), choices[0])


CONF, BACKUPS, DAEMON = paths(MANAGER)
if DAEMON == "clamd":
    DAEMON = unit("clamd", "clamav-daemon")
elif DAEMON == "clamav-daemon":
    DAEMON = unit("clamav-daemon", "clamd")
ONACC = unit("clamav-clamonacc", "clamonacc")
FRESH = unit("freshclam", "clamav-freshclam") if MANAGER == "zypper" else unit("clamav-freshclam", "freshclam")
SSH = unit("ssh", "sshd") if MANAGER == "apt" else unit("sshd", "ssh")
OSN = unit("opensnitch", "opensnitchd")


def clamd_binary():
    # W Debianie /usr/sbin zwykle nie należy do PATH sesji użytkownika.
    executable = shutil.which("clamd")
    if not executable and not Path("/usr/sbin").is_symlink():
        executable = shutil.which("clamd", path="/usr/sbin")
    return executable or "clamd"


def option(key, default, path=CONF):
    try:
        text = Path(path).read_text(errors="replace")
    except OSError:
        return default
    match = re.search(r"^[ \t]*" + re.escape(key) + r'[ \t]+"?(/[^"\s]+)"?[ \t]*$', text, re.M | re.I)
    return match[1] if match else default


DATABASE = option("DatabaseDirectory", "/var/lib/clamav")
APPARMOR = Path("/sys/module/apparmor/parameters/enabled")
SELINUX = Path("/sys/fs/selinux/enforce")
USE_APPARMOR = not SELINUX.exists() and (
    APPARMOR.exists() or MANAGER in ("apt", "zypper"))
MAC = "AppArmor" if USE_APPARMOR else "SELinux"


def security_mode(run):
    if not USE_APPARMOR:
        try:
            value = SELINUX.read_text().strip()
        except OSError:
            return run("getenforce") or "unknown"
        return {"1": "Enforcing", "0": "Permissive"}.get(value, "unknown")
    try:
        state = APPARMOR.read_text().strip()
        if state == "N":
            return "Disabled"
        if state == "Y":
            return "Enabled"
    except OSError:
        pass
    return "unknown"


def clamd_workdir(default):
    # Profil clamd w Debianie i Ubuntu zezwala na zapis w /tmp, w HOME tylko na odczyt.
    if USE_APPARMOR and Path("/etc/apparmor.d/usr.sbin.clamd").is_file():
        try:
            if APPARMOR.read_text().strip() == "N":
                return default
        except OSError:
            pass
        return "/tmp"
    return default


def restricted_home_scan(roots):
    """Przy konserwatywnej polityce Fedory wybierz skaner z uprawnieniami użytkownika."""
    try:
        if SELINUX.read_text().strip() != "1":
            return False
        # Pierwsza wartość to bieżące ustawienie, druga to oczekująca zmiana.
        flag = SELINUX.parent / "booleans/antivirus_can_scan_system"
        if flag.read_text().split()[:1] != ["0"]:
            return False
    except OSError:
        return False
    homes = (Path("/home"), Path.home())
    return any(path.is_relative_to(home) or home.is_relative_to(path)
               for path in map(Path, roots) for home in homes)
