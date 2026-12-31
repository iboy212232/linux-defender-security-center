"""Etap 7–8: ciągła praca nowego monitora, uruchamiana przez panel w jednostce użytkownika.

Prywatny clamd z limitami z engine kończy pracę razem z tą jednostką. Utrata zdarzeń
zatrzymuje monitor (bez automatycznego pełnego skanu). Kwarantanna jest domyślnie wyłączona.
"""
import argparse
import fcntl
import hashlib
import html
from functools import partial
import os
from pathlib import Path
import re
import select
import signal
import subprocess
import tempfile
import threading
import time

from panel_ui import linux
from . import detections
from .gate import ClamdEngine
from .monitor import TIMEOUT_RETRIES, Monitor, Session, write_private, write_status
from .quarantine import STORE, isolate

UNIT = "clamav-panel-monitor.service"
RUNTIME = Path(os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}")
STATUS = RUNTIME / "clamav-panel/monitor.json"
EXCLUDE = Path.home() / ".config/clamav-panel/monitor-wykluczenia"
CONF = Path(linux.CONF)
PUBLISH_EVERY = 5
ENGINE_EVERY = 60
MAX_FILE = 1024**3
# Odstęp między skanami dużego pliku danych (indeks, baza zapisywana co kilka minut).
COOLDOWN = 30 * 60
# MaxScanSize obejmuje także dane zagnieżdżone.
# PCREMaxFileSize (domyślnie 100M) inaczej po cichu pomija sygnatury PCRE i daje „OK”.
# ReadTimeout (domyślnie 120 s) zrywa sesję w trakcie długiej analizy; ma pasować do limitu czasu monitora.
LIMITS = (f"MaxFileSize {MAX_FILE}\nMaxScanSize {MAX_FILE}\nPCREMaxFileSize {MAX_FILE}\n"
          f"ReadTimeout {TIMEOUT_RETRIES[-1][2]}\n")


MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]


def db_time(reply):
    """Czas bazy z odpowiedzi VERSION albo None."""
    try:
        # Bez strptime: nazwy miesięcy clamd są angielskie niezależnie od locale procesu.
        _, month, day, clock, year = reply.decode().strip("\0").split("/", 2)[2].split()
        hour, minute, second = map(int, clock.split(":"))
        return int(time.mktime((int(year), MONTHS.index(month) + 1, int(day), hour, minute, second, 0, 0, -1)))
    except (IndexError, ValueError, UnicodeDecodeError):
        return None


def exclusions(root, path=EXCLUDE, conf=CONF, always=()):
    """Plik użytkownika i lista „Wykluczone foldery” panelu (OnAccessExcludePath).

    Bezwzględne ścieżki pod root, po jednej w wierszu. Inne wiersze są pomijane.
    """
    base = os.fsencode(os.path.abspath(root)).rstrip(b"/") + b"/"
    # Magazyn kwarantanny i katalog roboczy silnika zawsze poza obserwacją, niezależnie od listy.
    lines = [os.fsencode(os.path.realpath(item)) for item in always]
    try:
        lines += Path(path).read_bytes().splitlines()
    except FileNotFoundError:
        pass
    try:
        lines += re.findall(rb"^(?:# clamav-panel: manual )?OnAccessExcludePath[ \t]+(.+?)\s*$",
                            Path(conf).read_bytes(), re.M)
    except FileNotFoundError:
        pass
    result = []
    for line in lines:
        line = os.path.normpath(line.strip()) if line.strip() else b""
        if line.startswith(base) and not line.startswith(b"#"):
            parts = tuple(line[len(base):].split(b"/"))
            if parts not in result:
                result.append(parts)
    return result


def exclusion_digest(parts):
    """Skrót listy wykluczeń: panel porównuje go z konfiguracją, ścieżki nie trafiają do stanu."""
    return hashlib.sha256(b"\0".join(b"/".join(p) for p in sorted(parts))).hexdigest()[:16]


def scope_exclusions(root, exclude_file, always, conf=CONF):
    """Jeden odczyt konfiguracji: (wykluczenia użytkownika do raportu, pełna lista dla monitora).

    Raportowany zakres musi być tym, który monitor faktycznie wczytał.
    """
    user = exclusions(root, exclude_file, conf)
    fixed = exclusions(root, os.devnull, os.devnull, always=always)
    return user, user + [item for item in fixed if item not in user]


def single(status):
    """Blokada jednej instancji na plik stanu (jednostka przejściowa i trwała mają ten sam).

    Zwraca otwarty plik: blokada trwa, dopóki proces go trzyma.
    """
    status = Path(status)
    status.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    lock = open(status.parent / (status.name + ".lock"), "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        lock.close()
        raise SystemExit("Monitor już działa: druga instancja nie zostanie uruchomiona") from None
    return lock


class Runner:
    def __init__(self, root, status=STATUS, *, quarantine=False, notify=True, store=STORE, version=None):
        self.root, self.status, self.quarantine, self.notify, self.store = root, status, quarantine, notify, store
        # version(): VERSION silnika monitora. Data bazy i brak odpowiedzi trafiają do stanu.
        self.version, self.engine, self.checked = version, {}, None
        self.scope = {}  # katalog główny i wczytane wykluczenia (liczba i skrót) dla panelu
        self.counts = dict(quarantined=0, quarantine_failed=0)
        self.children = []
        self.stop = threading.Event()
        self.aborted = False

    def report(self, name, status, detail, review=("", False), seen=None):
        if status != "found":
            return
        moved, why = False, ""
        if self.quarantine:
            try:
                isolate(self.root, os.fsencode(name).split(b"/"), detail, self.store, seen)
                self.counts["quarantined"] += 1
                moved = True
            except (OSError, ValueError) as exc:
                self.counts["quarantine_failed"] += 1
                # Np. dowiązania twarde albo zmiana po skanie: użytkownik musi wiedzieć dlaczego.
                why = f" Powód: {exc.strerror or exc}" if isinstance(exc, OSError) else f" Powód: {exc}"
        note, muted = review
        if self.notify and (not muted or self.quarantine):
            # Nazwa trafia tylko do lokalnego powiadomienia, nie do pliku stanu.
            text = f"{name}\n{detail}\n" + ("Przeniesiono do kwarantanny." if moved else "Plik pozostał na miejscu." + why)
            if note:
                text += "\n" + note
            text = html.escape(text)
            self.children = [p for p in self.children if p.poll() is None]
            try:
                self.children.append(subprocess.Popen(
                    ["notify-send", "-u", "critical", "-a", "Panel bezpieczeństwa", "Wykryto zagrożenie", text],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
            except OSError:
                pass

    def publish(self, state, **extra):
        try:
            write_status(self.status, dict(state, **self.counts, **self.engine, **self.scope),
                         invocation=os.environ.get("INVOCATION_ID", ""), **extra)
        except OSError:
            pass  # Usterka pliku stanu nie może zatrzymać odbioru zdarzeń.

    def publish_details(self, monitor):
        # Nazwy trafiają wyłącznie do oddzielnego prywatnego pliku sesji.
        try:
            rows = monitor.unresolved_details()
            write_private(Path(self.status).with_suffix(".unresolved.json"),
                          dict(invocation=os.environ.get("INVOCATION_ID", ""),
                               root=os.path.abspath(self.root), items=rows))
        except OSError:
            pass

    def serve(self, monitor):
        with monitor:
            last = 0.0
            while not self.stop.is_set():
                try:
                    busy = monitor.step()
                except Exception as exc:
                    self.aborted = True
                    self.publish(monitor.status(), aborted=True, error=type(exc).__name__)
                    raise
                now = time.monotonic()
                if self.version and (self.checked is None or now - self.checked >= ENGINE_EVERY):
                    self.checked = now
                    monitor.prune()
                    try:
                        stamp = db_time(self.version())
                        # Brak daty w odpowiedzi to stan jawny, nie brak pola (brak pola = starszy format).
                        self.engine = dict(engine_unreachable=False, db_unknown=stamp is None,
                                           **({"db_time": stamp} if stamp else {}))
                    except OSError:
                        self.engine = dict(self.engine, engine_unreachable=True)
                    last = 0.0  # opublikuj od razu
                if now - last >= PUBLISH_EVERY:
                    if isinstance(monitor, Monitor):
                        self.publish_details(monitor)
                    self.publish(monitor.status())
                    last = now
                if not busy:
                    select.select([monitor.notify], [], [], .5)
        self.publish(monitor.status())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default="/home")
    parser.add_argument("--quarantine", action="store_true")
    parser.add_argument("--no-notify", action="store_true")
    parser.add_argument("--bind", help="jednostka, z którą kończy pracę prywatny clamd")
    parser.add_argument("--status", default=STATUS, type=Path)
    parser.add_argument("--store", default=STORE, type=Path, help="katalog kwarantanny")
    parser.add_argument("--exclude-file", default=EXCLUDE, type=Path)
    args = parser.parse_args()
    if os.geteuid() == 0:
        raise PermissionError("Monitor działa wyłącznie na zwykłym koncie")
    os.umask(0o077)
    lock = single(args.status)  # noqa: F841 — trzymana do końca procesu
    from .home import plan
    from .engine import engine
    budget = plan()["budget"]
    if not budget:
        raise RuntimeError("Brak zapasu obserwacji inotify")
    runner = Runner(args.root, args.status, quarantine=args.quarantine, notify=not args.no_notify,
                    store=args.store)
    cache = detections.CACHE
    user, excluded = scope_exclusions(args.root, args.exclude_file, (args.store, cache))
    runner.scope = dict(root=os.path.abspath(args.root), exclusions=len(user), exclusions_digest=exclusion_digest(user))
    signal.signal(signal.SIGTERM, lambda *_: runner.stop.set())
    signal.signal(signal.SIGINT, lambda *_: runner.stop.set())
    cache.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        # Katalog roboczy na dysku /home: limity I/O silnika dotyczą właściwego urządzenia.
        # Pliki rozpakowane przez clamd też tutaj, nie w /dev/shm: tmpfs liczy się do MemoryMax silnika,
        # a 2 wątki × MaxScanSize 1 GiB + baza w trakcie przeładowania (~2 GB) przekroczyłyby 3 GB.
        with tempfile.TemporaryDirectory(prefix="monitor-", dir=cache) as temp:
            with engine(Path(temp), temp, "AlertExceedsMax yes\n" + LIMITS, runtime="infinity",
                        bind=args.bind) as (connector, group):
                runner.scope["missing_controllers"] = [
                    key for key in ("cpu", "memory", "io") if not (group / f"{key}.max").is_file()
                ]
                adapter = ClamdEngine(connector)
                runner.version = adapter.version
                review = partial(detections.review, cache / "alerts", adapter.version, scan=adapter.scan)
                monitor = Monitor(args.root, Session(connector), runner.report,
                                  extra_sessions=[Session(connector)], max_dirs=budget, max_bytes=MAX_FILE, cooldown=COOLDOWN,
                                  incremental=True, automatic_rescan=False, eco=True, versions=True, retry_timeouts=True,
                                  review=review if args.root == "/home" and args.status == STATUS and runner.notify else None,
                                  exclude=excluded)
                runner.serve(monitor)
    except Exception as exc:
        if not runner.aborted:
            runner.publish(dict(coverage="partial", observing=False), aborted=True, error=type(exc).__name__)
        raise


if __name__ == "__main__":
    main()
