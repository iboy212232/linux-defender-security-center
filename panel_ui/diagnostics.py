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
CAUSE_LABELS = {"limits": "przekroczone limity", "changed": "zmiana podczas analizy",
                "timeout": "przekroczony czas", "engine": "błąd silnika", "access": "odmowa dostępu",
                "other": "inne"}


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
    invalid = "nieczytelny stan"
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
        return "nie działa"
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
    gap_labels = {"gap_access": "odmowa dostępu", "gap_device": "inne urządzenie",
                  "gap_notdir": "ścieżka nie jest katalogiem", "gap_link": "dowiązanie symboliczne"}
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
        parts.append(f"zatrzymany po błędzie ({data.get('error', 'nieznany')}). Ochrona nie działa")
    elif not data["observing"]:
        return "zakończony"
    elif age > 60:
        return f"nie odpowiada od {int(age)} s"
    if data.get("engine_unreachable"):
        parts.append("silnik monitora nie odpowiada, nowe pliki nie są sprawdzane")
    if data.get("db_unknown"):
        parts.append("brak daty bazy silnika monitora")
    if "db_time" in data and current - data["db_time"] > DB_STALE:
        parts.append(f"nieaktualna baza silnika monitora ({int((current - data['db_time']) // 86400)} dni)")
    # Pokrycie i utrata zdarzeń to osobne ostrzeżenia. Pokazuj oba.
    if data.get("events_lost"):
        parts.append("utracono zdarzenia (" + ", ".join(data.get("lost_reasons", [])) +
                     "). Zalecany skan uzupełniający")
    coverage = data.get("coverage")
    if coverage == "registering":
        parts.append(f"uruchamianie, obserwowane katalogi: {data.get('watched_dirs', 0)}")
    if coverage == "partial" and not data.get("coverage_gaps"):
        parts.append("niepełne pokrycie")
    if data.get("coverage_gaps"):
        details = ", ".join(f"{label}: {data[k]}" for k, label in gap_labels.items() if data.get(k))
        parts.append(f"niepełne pokrycie, liczba luk: {data['coverage_gaps']} ({details or 'brak danych o przyczynie'})")
    if causes:
        # Jedna liczba z rozbiciem: przekroczone limity są częścią plików bez werdyktu, nie dodatkiem.
        details = ", ".join(f"{label}: {causes[k]}" for k, label in CAUSE_LABELS.items() if k in causes)
        parts.append(f"pliki bez werdyktu: {data['unresolved_scans']} ({details})")
    else:
        # Starszy format stanu bez rozbicia przyczyn.
        if data.get("unresolved_scans"):
            parts.append(f"pliki bez werdyktu: {data['unresolved_scans']}")
        if data.get("limits_exceeded"):
            parts.append(f"przekroczone limity: {data['limits_exceeded']}")
    if data.get("found"):
        parts.append(f"wykrycia: {data['found']}")
    if data.get("muted"):
        parts.append(f"wyciszone wykrycia: {data['muted']}")
    if data.get("quarantined"):
        parts.append(f"w kwarantannie: {data['quarantined']}")
    if data.get("quarantine_failed"):
        parts.append(f"nieprzeniesione do kwarantanny: {data['quarantine_failed']}")
    if data.get("assigned"):
        parts.append(f"w analizie: {data['assigned']}")
    if data.get("pending"):
        parts.append(f"w kolejce: {data['pending']}")
    if data.get("deferred"):
        parts.append(f"duże pliki czekające na odstęp: {data['deferred']}")
    return "; ".join(parts) or "działa"


def scope_text(state, current, configured, digest, now=None):
    """Zakres monitora dla ustawień ochrony. state z monitor_text(validated=...), current: raport
    bieżącego procesu; configured: ścieżki wykluczeń z konfiguracji (None = brak odczytu)."""
    lines = []
    if not state or not current:
        lines.append("Brak aktualnego raportu monitora.")
    else:
        coverage = {"complete": "pełne", "partial": "częściowe", "registering": "rejestracja katalogów"}[state["coverage"]]
        if state.get("coverage_gaps"):
            coverage += f", luki: {state['coverage_gaps']}"
        root = state.get("root")
        lines.append(f"Katalog główny: {root or 'brak danych (starszy format raportu)'} • "
                     f"obserwowane katalogi: {state.get('watched_dirs', 0)} • pokrycie: {coverage}")
        fallback = {"cpu": "niski priorytet CPU bez limitu procentowego",
                    "memory": "limit przestrzeni adresowej 3 GiB zamiast limitu pamięci grupy",
                    "io": "niski priorytet I/O bez limitu transferu"}
        if state.get("missing_controllers"):
            lines.append("Ograniczenia silnika przy bieżących ustawieniach systemd — "
                         + ", ".join(fallback[key] for key in state["missing_controllers"]))
        stamp = time.strftime("%H:%M:%S", time.localtime(state["time"]))
        age = int(state["age"])
        lines.append(f"Raport: {stamp} ({age} s temu" + (", nieaktualny)" if state["stale"] else ")"))
        lines.append(f"Kolejka: {state.get('pending', 0)}, w analizie: {state.get('assigned', 0)} • "
                     f"pliki bez werdyktu: {state.get('unresolved_scans', 0)}")
        if "exclusions" in state:
            lines.append(f"Wykluczenia wczytane przez monitor: {state['exclusions']}")
        else:
            lines.append("Wykluczenia wczytane przez monitor: brak danych (starszy format raportu)")
    if configured is None:
        lines.append("Wykluczenia w konfiguracji: nie udało się odczytać")
    else:
        shown = ", ".join(configured[:10]) + (f" i {len(configured) - 10} więcej" if len(configured) > 10 else "")
        lines.append(f"Wykluczenia w konfiguracji: {shown or 'brak'}")
        if current and state.get("exclusions_digest") and state["exclusions_digest"] != digest:
            lines.append("Zmiany wykluczeń zaczną obowiązywać po ponownym uruchomieniu monitora.")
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
    title = {Level.OK: "Wszystko w porządku", Level.PENDING: "Trwa sprawdzanie",
             Level.UNKNOWN: "Niepełne dane o bezpieczeństwie", Level.ERROR: "Wymaga uwagi"}[level]
    details = [text for severity, text in sorted(issues, key=lambda pair: pair[0], reverse=True)
               if severity != Level.OK]
    return level, title, " · ".join(details) or "Wszystkie zabezpieczenia działają."


def monitor_summary(running, invocation, state, report, started=None, now=None):
    """Nagłówek i potwierdzenie pełnej obserwacji dla bieżącego procesu systemd.

    started: czas wejścia jednostki w stan aktywny (time.monotonic()).
    """
    if running is None:
        return "Brak danych o monitorze", Level.UNKNOWN
    if not running:
        if state.get("aborted"):
            return "Monitor zatrzymany po błędzie", Level.ERROR
        return "Monitor wyłączony", Level.ERROR
    if not state and report == "nieczytelny stan":
        return "Nieczytelny stan monitora", Level.UNKNOWN
    if not invocation:
        return "Brak identyfikatora procesu monitora", Level.UNKNOWN
    if state.get("invocation") != invocation:
        if started is None:
            return "Brak czasu startu monitora", Level.UNKNOWN
        if (time.monotonic() if now is None else now) - started > FIRST_REPORT:
            return "Brak raportu monitora", Level.ERROR
        return "Uruchamianie monitora", Level.PENDING
    # Raport bieżącego procesu: wszystkie problemy naraz, wykrycie zawsze pierwsze.
    problems = []
    if state.get("found") or state.get("quarantine_failed"):
        problems.append("Monitor wykrył zagrożenia")
    if state.get("events_lost"):
        problems.append("Monitor utracił zdarzenia")
    if state.get("aborted") or not state["observing"]:
        problems.append("Obserwacja zatrzymana")
    if state["stale"]:
        problems.append("Monitor nie odpowiada")
    if state["coverage"] == "partial" or state.get("coverage_gaps"):
        problems.append("Niepełne pokrycie monitora")
    if state.get("engine_unreachable"):
        problems.append("Silnik monitora nie odpowiada")
    if state.get("db_unknown") or "db_time" in state and time.time() - state["db_time"] > DB_STALE:
        problems.append("Nieaktualna baza monitora")
    causes = state.get("unresolved_causes") or {}
    # Plik zmieniany w trakcie analizy wraca do kolejki przy kolejnym zapisie: opóźnienie, nie luka.
    changing = state.get("unresolved_scans") and set(causes) == {"changed"} and not state.get("limits_exceeded")
    if not changing and (state.get("unresolved_scans") or state.get("limits_exceeded")):
        problems.append("Skany bez werdyktu")
    registering = state["coverage"] == "registering"
    if problems:
        return " • ".join(problems + ["Rejestracja katalogów"] * registering), Level.ERROR
    if registering:
        return "Rejestracja katalogów", Level.PENDING
    if changing:
        return "Monitor działa • pliki w trakcie zmian", Level.OK
    return "Monitor działa", Level.OK


def service_label(active):
    return "brak danych" if active is None else "działa" if active else "wyłączona"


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
        event = "Błędne hasło" if kind.startswith("Failed") else "Nieznany użytkownik"
    elif pam and valid_ip(pam[1]):
        user, addr, event = pam[2] or "", pam[1], "Błąd uwierzytelniania"
    else:
        user, addr, event = "", "", msg
    return [when, user, addr, event]
