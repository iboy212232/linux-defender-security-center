"""Odczyt stanu usług oraz polecenia sterujące monitorem użytkownika."""
import os
import signal
import subprocess
import sys

from PyQt6.QtCore import QThread, pyqtSignal

from .linux import DAEMON, FRESH, ONACC, OSN, SSH

TRIAL = "clamav-panel-trial"
MONITOR_UNIT = "clamav-panel-monitor.service"


def monitor_autostart(unit):
    """Stan trwałego wpisu, nawet kiedy systemd widzi jednostkę tymczasową.

    Te same zasady co zainstaluj.sh: własne dowiązanie (../nazwa albo pełna ścieżka) z plikiem
    jednostki = True; brak dowiązania = False; własne dowiązanie bez pliku = „broken”
    (instalator je naprawi lub usunie); obce dowiązanie albo inny plik = None (bez nadpisywania).
    """
    link = unit.parent / "default.target.wants" / unit.name
    try:
        target = link.readlink()
    except FileNotFoundError:
        return False
    except OSError:
        return None
    if str(target) not in (f"../{unit.name}", str(unit)):
        return None
    return True if unit.is_file() else "broken"


def autostart_pending(unit):
    """„on”/„off”, gdy zainstaluj.sh zapisał zmianę, ale daemon-reload jej nie potwierdził."""
    try:
        value = (unit.parents[2] / "clamav-panel/autostart-pending").read_text().strip()
    except (OSError, UnicodeError):
        return None
    return value if value in ("on", "off") else None


def run(*cmd):
    try:
        return subprocess.run(cmd, check=False, capture_output=True, text=True, errors="replace", timeout=5).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return ""


class Reader(QThread):
    """Odczyty poleceń poza wątkiem GUI. job(read) zwraca wynik przekazywany sygnałem done.

    read(*cmd, ok=(0,)) daje stdout albo None przy błędzie, przekroczeniu czasu lub
    zatrzymaniu: brak odczytu różni się od pustej listy. stop() zabija grupę procesów polecenia.
    """
    done = pyqtSignal(object)

    def __init__(self, parent, job):
        super().__init__(parent)
        self.job, self.proc, self.stopped = job, None, False

    def read(self, *cmd, ok=(0,)):
        if self.stopped:
            return None
        try:
            self.proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                         stderr=subprocess.DEVNULL, text=True, errors="replace",
                                         start_new_session=True)
        except OSError:
            return None
        try:
            out, _ = self.proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            self.kill()
            self.proc.communicate()
            return None
        return out.strip() if self.proc.returncode in ok and not self.stopped else None

    def kill(self):
        proc = self.proc
        if proc and proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass

    def run(self):
        self.done.emit(self.job(self.read))

    def stop(self):
        self.stopped = True
        self.kill()
        self.wait()


def is_active(unit, user=False):
    base = ["systemctl", "--user"] if user else ["systemctl"]
    state = run(*base, "is-active", unit)
    return {"active": True, "inactive": False, "failed": False}.get(state)


def service_status(project, interrupted):
    data = {}
    for unit in (ONACC, DAEMON, FRESH, OSN, "firewalld", SSH):
        if interrupted():
            return
        data[unit] = is_active(unit)
    if data[FRESH] is not True:
        for timer in ("clamav-freshclam-once.timer", "freshclam.timer", "clamav-freshclam.timer"):
            if is_active(timer):
                data[FRESH] = True
                break
    if data[SSH] is not True and is_active(SSH + ".socket"):
        data[SSH] = True
    data["autostart"] = run("systemctl", "is-enabled", ONACC)
    data["trial"] = is_active(TRIAL)
    data["new_monitor"] = (is_active(MONITOR_UNIT, user=True)
                           if (project / "experimental/runner.py").is_file() else None)
    if data["new_monitor"]:
        props = dict(line.partition("=")[::2] for line in run(
            "systemctl", "--user", "show", MONITOR_UNIT, "--property=InvocationID",
            "--property=ActiveEnterTimestampMonotonic").splitlines())
        data["invocation"] = props.get("InvocationID", "")
        # CLOCK_MONOTONIC systemd = time.monotonic(): limit liczony od startu procesu, nie od odświeżenia panelu.
        started = props.get("ActiveEnterTimestampMonotonic", "")
        data["started"] = int(started) / 1e6 if started.isdigit() and int(started) else None
    return data


def monitor_start(project, move):
    return ["systemd-run", "--user", "--collect", "--quiet", "--unit", MONITOR_UNIT,
           f"--working-directory={project}", "--property=Nice=10", "--property=CPUQuota=50%",
           "--property=IOSchedulingClass=idle", "--property=MemoryMax=1G",
           "--property=TimeoutStopSec=15s", sys.executable, "-B", "-m", "experimental.runner",
           "--bind", MONITOR_UNIT] + (["--quarantine"] if move else [])
