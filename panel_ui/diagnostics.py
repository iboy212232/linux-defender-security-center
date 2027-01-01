"""Kontrole w tle i ocena stanu monitora."""
import ipaddress
import json
import os
import re
import stat
import time
from enum import IntEnum

from PyQt6.QtCore import QObject, QProcess, QProcessEnvironment, QTimer, pyqtSignal

from . import linux, updates

DB_STALE = 3 * 86400  # baza daily starsza niż 3 dni: freshclam nie działa albo silnik jej nie wczytał
# Silnik ma 100 s na utworzenie gniazda.
FIRST_REPORT = 120
CAUSE_LABELS = {"limits": 'limits exceeded', "changed": 'change during analysis',
                "timeout": 'time exceeded', "engine": 'Engine error', "access": 'refusal of access',
                "other": "other"}


def monitor_details(path, invocation):
    """Szczegóły tylko z bieżącego procesu, odczytywane po kliknięciu."""
    try:
        fd = os.open(path.with_suffix(".unresolved.json"), os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077
                    or info.st_size > 8 * 1024**2):
                return []
            data = json.loads(stream.read(info.st_size))
        if not invocation or data["invocation"] != invocation:
            return []
        lines = []
        for name, why, attempt in data["items"]:
            location = os.path.join(data["root"], name)
            label = CAUSE_LABELS[why]
            if why == "timeout":
                label += f" • ponowienia: {int(attempt)}/3"
            lines.append(f"{json.dumps(location, ensure_ascii=False)} — {label}")
        return lines
    except (OSError, ValueError, TypeError, KeyError, RecursionError, OverflowError):
        return []


def monitor_text(path, now=None, *, validated=None):
    """Stan nowego monitora (etap 7). Plik zapisuje experimental.monitor.write_status."""
    invalid = "unreadable state"
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or info.st_mode & 0o077 or info.st_size > 16384):
                return invalid
            data = json.loads(os.read(fd, 16385))
        finally:
            os.close(fd)
    except FileNotFoundError:
        return 'not working'
    except (OSError, ValueError, RecursionError, OverflowError):
        return invalid
    if not isinstance(data, dict):
        return invalid
    stamp = data.get("time")
    current = time.time() if now is None else now
    if type(stamp) not in (int, float) or not 0 < stamp <= current:
        return invalid
    age = current - stamp
    if type(data.get("observing")) is not bool or any(
            type(data.get(k, False)) is not bool for k in ("aborted", "events_lost")):
        return invalid
    missing = data.get("missing_controllers", [])
    if not isinstance(missing, list) or len(missing) > 3 or any(k not in ("cpu", "memory", "io") for k in missing):
        return invalid
    gap_labels = {"gap_access": 'refusal of access', "gap_device": 'other device',
                  "gap_notdir": 'path is not a directory', "gap_link": 'symbolic link'}
    for key in (*gap_labels, "watched_dirs", "coverage_gaps", "pending", "deferred", "assigned", "unresolved_scans",
                "limits_exceeded", "found", "muted", "excluded", "quarantined", "quarantine_failed", "exclusions"):
        value = data.get(key, 0)
        if type(value) is not int or not 0 <= value <= 2**63 - 1:
            return invalid
    if "db_time" in data and (type(data["db_time"]) is not int or data["db_time"] <= 0):
        return invalid
    if type(data.get("engine_unreachable", False)) is not bool or type(data.get("db_unknown", False)) is not bool:
        return invalid
    if any(k in data for k in gap_labels) and sum(data.get(k, 0) for k in gap_labels) != data.get("coverage_gaps", 0):
        return invalid
    causes = data.get("unresolved_causes", {})
    if not isinstance(causes, dict) or any(k not in CAUSE_LABELS or type(v) is not int or v < 1
                                           for k, v in causes.items()) or \
            (causes and sum(causes.values()) != data.get("unresolved_scans", 0)):
        return invalid
    reasons = data.get("lost_reasons", [])
    if not isinstance(reasons, list) or any(
            item not in ("queue_full", "kernel_overflow", "root_lost") for item in reasons):
        return invalid
    if "error" in data and (not isinstance(data["error"], str)
                            or not re.fullmatch(r"[a-zA-Z_]{1,80}", data["error"])):
        return invalid
    if "root" in data and (not isinstance(data["root"], str) or not data["root"].startswith("/")
                           or len(data["root"]) > 4096):
        return invalid
    if "exclusions_digest" in data and (not isinstance(data["exclusions_digest"], str)
                                        or not re.fullmatch(r"[0-9a-f]{16}", data["exclusions_digest"])):
        return invalid
    if data.get("coverage") not in ("registering", "partial", "complete"):
        return invalid
    if validated is not None:
        validated.update(data, stale=age > 60, age=age)
    parts = []
    if data.get("aborted"):
        parts.append(f"stopped after error ({data.get('error', 'unknown')}) Protection is inactive")
    elif not data["observing"]:
        return 'completed'
    elif age > 60:
        return f'is not responding to {int(age)} s'
    if data.get("engine_unreachable"):
        parts.append('monitor engine not responding, new files are not checked')
    if data.get("db_unknown"):
        parts.append('no date of the monitor engine base')
    if "db_time" in data and current - data["db_time"] > DB_STALE:
        parts.append(f"outdated monitor engine base ({int((current - data['db_time']) // 86400)} days)")
    # Pokrycie i utrata zdarzeń to osobne ostrzeżenia. Pokazuj oba.
    if data.get("events_lost"):
        parts.append('event lost (' + ", ".join(data.get("lost_reasons", [])) +
                     '). Recommended supplementary scan')
    coverage = data.get("coverage")
    if coverage == "registering":
        parts.append(f"startup, observed directories: {data.get('watched_dirs', 0)}")
    if coverage == "partial" and not data.get("coverage_gaps"):
        parts.append('incomplete coverage')
    if data.get("coverage_gaps"):
        details = ", ".join(f"{label}: {data[k]}" for k, label in gap_labels.items() if data.get(k))
        parts.append(f"incomplete coverage, number of gaps: {data['coverage_gaps']} ({details or 'no cause data'})")
    if causes:
        # Jedna liczba z rozbiciem: przekroczone limity są częścią plików bez werdyktu, nie dodatkiem.
        details = ", ".join(f"{label}: {causes[k]}" for k, label in CAUSE_LABELS.items() if k in causes)
        parts.append(f"files without verdict: {data['unresolved_scans']} ({details})")
    else:
        # Starszy format stanu bez rozbicia przyczyn.
        if data.get("unresolved_scans"):
            parts.append(f"files without verdict: {data['unresolved_scans']}")
        if data.get("limits_exceeded"):
            parts.append(f"exceeding the limits: {data['limits_exceeded']}")
    if data.get("found"):
        parts.append(f"detection: {data['found']}")
    if data.get("muted"):
        parts.append(f"silenced detection: {data['muted']}")
    if data.get("quarantined"):
        parts.append(f"in quarantine: {data['quarantined']}")
    if data.get("quarantine_failed"):
        parts.append(f"not brought into quarantine: {data['quarantine_failed']}")
    if data.get("assigned"):
        parts.append(f"being analyzed: {data['assigned']}")
    if data.get("pending"):
        parts.append(f"in line: {data['pending']}")
    if data.get("deferred"):
        parts.append(f"large files waiting for an interval: {data['deferred']}")
    return "; ".join(parts) or 'works'


def scope_text(state, current, configured, digest, now=None):
    """Zakres monitora dla ustawień ochrony. state z monitor_text(validated=...), current: raport
    bieżącego procesu; configured: ścieżki wykluczeń z konfiguracji (None = brak odczytu)."""
    lines = []
    if not state or not current:
        lines.append('No current monitor report.')
    else:
        coverage = {"complete": 'full', "partial": 'partial', "registering": 'directory registration'}[state["coverage"]]
        if state.get("coverage_gaps"):
            coverage += f", gaps: {state['coverage_gaps']}"
        root = state.get("root")
        lines.append(f"Main directory: {root or 'no data (older report format)'} • directories observed: {state.get('watched_dirs', 0)} • cover: {coverage}")
        fallback = {"cpu": 'low CPU priority without a percentage limit',
                    "memory": 'address space limit 3 GiB instead of group memory limit',
                    "io": 'Low I/O priority without a transfer limit'}
        if state.get("missing_controllers"):
            lines.append('Engine limitations for the current systemd settings '
                         + ", ".join(fallback[key] for key in state["missing_controllers"]))
        stamp = time.strftime("%H:%M:%S", time.localtime(state["time"]))
        age = int(state["age"])
        lines.append(f'Report: {stamp} ({age} s ago' + (", stale)" if state["stale"] else ")"))
        lines.append(f"Queue: {state.get('pending', 0)}, being analyzed: {state.get('assigned', 0)} • files without verdict: {state.get('unresolved_scans', 0)}")
        if "exclusions" in state:
            lines.append(f"Exclusions loaded by the monitor: {state['exclusions']}")
        else:
            lines.append('Exclusions loaded by the monitor: no data (older report format)')
    if configured is None:
        lines.append('Exclusions in configuration: failed to read')
    else:
        shown = ", ".join(configured[:10]) + (f' and {len(configured) - 10} more' if len(configured) > 10 else "")
        lines.append(f"Exclusions in configuration: {shown or 'unknown'}")
        if current and state.get("exclusions_digest") and state["exclusions_digest"] != digest:
            lines.append('Changes in exclusion will start when the monitor is restarted.')
    return "\n".join(lines)


class Level(IntEnum):
    """Kolejność określa pierwszeństwo komunikatów w podsumowaniu."""
    OK = 0
    PENDING = 1
    UNKNOWN = 2
    ERROR = 3


def services_level(*states):
    if False in states:
        return Level.ERROR
    return Level.UNKNOWN if None in states else Level.OK


def check_level(result):
    if result is None:
        return Level.PENDING
    return Level.UNKNOWN if result is False else Level.OK


def summary(issues):
    level = max((severity for severity, _ in issues), default=Level.OK)
    title = {Level.OK: "Everything's fine.", Level.PENDING: 'Checking ongoing',
             Level.UNKNOWN: 'Incomplete security data', Level.ERROR: 'Needs attention'}[level]
    details = [text for severity, text in sorted(issues, key=lambda pair: pair[0], reverse=True)
               if severity != Level.OK]
    return level, title, " · ".join(details) or "All security's working."


def monitor_summary(running, invocation, state, report, started=None, now=None):
    """Nagłówek i potwierdzenie pełnej obserwacji dla bieżącego procesu systemd.

    started: czas wejścia jednostki w stan aktywny (time.monotonic()).
    """
    if running is None:
        return 'No monitor data available', Level.UNKNOWN
    if not running:
        if state.get("aborted"):
            return 'Monitor stopped after error', Level.ERROR
        return 'Monitor disabled', Level.ERROR
    if not state and report == "unreadable state":
        return 'Unreadable monitor state', Level.UNKNOWN
    if not invocation:
        return 'No monitor process identifier', Level.UNKNOWN
    if state.get("invocation") != invocation:
        if started is None:
            return 'No monitor start time', Level.UNKNOWN
        if (time.monotonic() if now is None else now) - started > FIRST_REPORT:
            return 'No monitor report', Level.ERROR
        return 'Activating the Monitor', Level.PENDING
    # Raport bieżącego procesu: wszystkie problemy naraz, wykrycie zawsze pierwsze.
    problems = []
    if state.get("found") or state.get("quarantine_failed"):
        problems.append('The monitor detected threats.')
    if state.get("events_lost"):
        problems.append('Monitor lost events')
    if state.get("aborted") or not state["observing"]:
        problems.append('Monitoring stopped')
    if state["stale"]:
        problems.append('Monitor not responding')
    if state["coverage"] == "partial" or state.get("coverage_gaps"):
        problems.append('Incomplete monitor coverage')
    if state.get("engine_unreachable"):
        problems.append('Monitor engine not responding')
    if state.get("db_unknown") or "db_time" in state and time.time() - state["db_time"] > DB_STALE:
        problems.append('Monitor signature database is out of date')
    causes = state.get("unresolved_causes") or {}
    # Plik zmieniany w trakcie analizy wraca do kolejki przy kolejnym zapisie: opóźnienie, nie luka.
    changing = state.get("unresolved_scans") and set(causes) == {"changed"} and not state.get("limits_exceeded")
    if not changing and (state.get("unresolved_scans") or state.get("limits_exceeded")):
        problems.append('Scans without a verdict')
    registering = state["coverage"] == "registering"
    if problems:
        return " • ".join(problems + ['Recording of catalogues'] * registering), Level.ERROR
    if registering:
        return 'Recording of catalogues', Level.PENDING
    if changing:
        return 'Monitor works • files during changes', Level.OK
    return 'Monitor works', Level.OK


def service_label(active):
    return 'no data available' if active is None else 'works' if active else 'disabled'


class Checks(QObject):
    """Wolniejsze kontrole działają niezależnie i można je zatrzymać przy wyjściu."""
    result = pyqtSignal(object, object)

    def __init__(self, parent):
        super().__init__(parent)
        self.values = [None, None]
        self.jobs = []

    def start(self):
        if self.jobs:
            return
        if updates.COMMAND:
            self.read(0, updates.COMMAND)
        else:
            self.values[0] = False
        self.read(1, ["journalctl", "-q", "-u", linux.SSH, "--since", "-7d", "--no-pager",
                      "-g", "Failed password|Invalid user|authentication failure"])

    def read(self, index, cmd):
        proc = QProcess(self)
        self.jobs.append(proc)
        env = QProcessEnvironment.systemEnvironment()
        env.insert("LC_ALL", "C")
        proc.setProcessEnvironment(env)
        proc.setStandardInputFile(QProcess.nullDevice())

        def finish(code, status):
            value = False
            # journalctl -g zwraca 1 także przy braku dopasowań. Błąd odczytu ma komunikat.
            stderr = bytes(proc.readAllStandardError()).strip()
            if status == QProcess.ExitStatus.NormalExit:
                output = bytes(proc.readAllStandardOutput()).decode(errors="replace")
                if index == 0:
                    value = updates.parse(cmd[0], code, output, stderr.decode(errors="replace"))
                elif code in (0, 1) and not stderr:
                    value = output.splitlines()
            self.values[index] = value
            self.jobs.remove(proc)
            proc.deleteLater()
            self.result.emit(*self.values)

        proc.finished.connect(finish)
        proc.errorOccurred.connect(lambda err: finish(-1, None) if err == QProcess.ProcessError.FailedToStart else None)
        timer = QTimer(proc)
        timer.setSingleShot(True)
        timer.timeout.connect(proc.kill)
        timer.start(90000)
        proc.start(cmd[0], cmd[1:])

    def stop(self):
        for proc in self.jobs.copy():
            proc.kill()
            proc.waitForFinished()


def valid_ip(text):
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def ssh_row(line):
    """Wiersz dziennika sshd → [czas, użytkownik, adres, zdarzenie]; nieznany format zostaje w ostatniej kolumnie.
    Nazwę użytkownika wybiera łączący się, więc adres jest brany z końca wiersza sshd albo z rhost= zakotwiczonego wiersza PAM."""
    m = re.match(r"(\S+ +\S+ \S+) \S+ [^:]+: (.*)", line)
    when, msg = m.groups() if m else ("", line)
    sshd = re.fullmatch(r"(Failed password for (?:invalid user )?|Invalid user )(.*) from (\S+) port \d+(?: ssh2)?", msg)
    # pola PAM przed rhost= nie zawierają spacji, nazwa użytkownika stoi dopiero za adresem
    pam = re.fullmatch(r"pam_\w+\(sshd:auth\): authentication failure;(?: \w+=\S*)*? rhost=(\S*)(?: +user=(.*))?\s*", msg)
    if sshd and valid_ip(sshd[3]):
        kind, user, addr = sshd.groups()
        event = 'Invalid password' if kind.startswith("Failed") else 'Unknown user'
    elif pam and valid_ip(pam[1]):
        user, addr, event = pam[2] or "", pam[1], 'Authentication Error'
    else:
        user, addr, event = "", "", msg
    return [when, user, addr, event]
