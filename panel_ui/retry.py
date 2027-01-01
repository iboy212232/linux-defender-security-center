"""Ponowne skanowanie po przekroczeniu limitu. Każda runda ma własny proces clamd."""
import os
import socket
import sqlite3
import stat
import subprocess
import tempfile
import time
from collections import Counter, deque
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path

from PyQt6.QtCore import QThread

from .linux import DATABASE, clamd_binary, clamd_workdir
from .scan import FileChanged, LimitExceeded, clean_cache, digest_fd, direct_scan, matches, prepare_cache, scan_identity


@dataclass(frozen=True)
class Round:
    seconds: int
    depth: int
    workers: int


ROUNDS = (Round(600, 17, 10), Round(1800, 32, 8))


@dataclass(frozen=True)
class Target:
    index: int
    path: bytes
    expected: tuple | None


@dataclass
class Result:
    target: Target
    verdict: str | Exception | None
    copied: bool = False
    saved: bool = False
    cache_error: str = ""


@contextmanager
def engine(settings, stop):
    # Krótka ścieżka gniazda AF_UNIX, prywatny katalog i oddzielne miejsce na archiwa.
    with tempfile.TemporaryDirectory(prefix="clam-retry-", dir="/tmp") as tmp, \
            tempfile.TemporaryDirectory(prefix="clam-unpack-", dir=clamd_workdir("/var/tmp")) as unpack:
        address = str(Path(tmp) / "clamd.sock")
        conf = Path(tmp) / "clamd.conf"
        conf.write_text(f"""LocalSocket {address}
LocalSocketMode 600
TemporaryDirectory {unpack}
DatabaseDirectory {DATABASE}
MaxThreads {settings.workers}
MaxQueue 40
ReadTimeout {settings.seconds + 120}
MaxScanTime {settings.seconds * 1000}
MaxRecursion {settings.depth}
MaxFileSize 512M
MaxScanSize 1800M
MaxFiles 100000
AlertExceedsMax yes
AlertEncrypted yes
SelfCheck 0
""")
        with tempfile.TemporaryFile(dir=tmp) as log:
            proc = subprocess.Popen([clamd_binary(), "--foreground", "-c", str(conf)], cwd=tmp,
                                    stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
            try:
                try:
                    os.setpriority(os.PRIO_PROCESS, proc.pid, 10)
                except OSError:
                    pass
                deadline = time.monotonic() + 180
                while not stop.is_set():
                    if proc.poll() is not None:
                        log.seek(0)
                        detail = log.read().decode(errors="replace").strip()[-300:]
                        raise OSError(f"Nie uruchomiono dodatkowego clamd. {detail}")
                    if time.monotonic() > deadline:
                        raise TimeoutError("Przekroczono czas startu dodatkowego clamd")
                    try:
                        with socket.socket(socket.AF_UNIX) as sock:
                            sock.settimeout(1)
                            sock.connect(address)
                            sock.sendall(b"zPING\0")
                            if sock.recv(32) == b"PONG\0":
                                break
                    except OSError:
                        pass
                    stop.wait(.2)
                yield address, proc
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(3)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()


def fingerprint(target, stop):
    fd = os.open(target.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or not matches(info, target.expected):
            raise FileChanged("Plik zmienił się przed ponowną analizą")
        digest = digest_fd(fd, info.st_size, stop)
        if not digest or not matches(os.fstat(fd), target.expected):
            raise FileChanged("Plik zmienił się podczas obliczania SHA-256")
        return digest
    finally:
        os.close(fd)


def verify(target, address, stop, seconds):
    # Nawet dla nośników bez pamięci sprawdzamy, czy analizowany deskryptor pozostał ten sam.
    st = os.lstat(target.path)
    expected = target.expected or scan_identity(st)
    if not stat.S_ISREG(st.st_mode) or not matches(st, expected):
        raise FileChanged("Plik zmienił się przed ponowną analizą")
    verified = []
    result, = direct_scan(address, [target.path], stop, [expected], verified, retry_seconds=seconds)
    if result is None and (verified != [0] or not matches(os.lstat(target.path), expected)):
        raise FileChanged("Nie potwierdzono tożsamości pliku po analizie")
    return result


def save_verified(cache, target):
    # Zapis pojedynczego wyniku bez czyszczenia całej tabeli przy każdym pliku.
    prepare_cache(cache)
    with closing(clean_cache(cache)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        if not matches(os.lstat(target.path), target.expected):
            raise FileChanged("Plik zmienił się przed zapisem")
        db.execute("DELETE FROM limits WHERE dev=? AND ino=?", target.expected[:2])
        db.execute("INSERT OR REPLACE INTO clean VALUES (?, ?, ?, ?, ?, ?)", (*target.expected, time.time()))


class ChangedWorker(QThread):
    """Trzy przejścia po nadal zmieniających się plikach, bez użycia pamięci OK."""
    delays = (0.25, 0.5, 1.0)

    def __init__(self, paths, address, stop, resume):
        super().__init__()
        self.paths, self.address = paths, address
        self.stop, self.resume = stop, resume
        self.results = []
        self.attempt = 0
        self.failure = None

    def run(self):
        pending = self.paths
        for attempt, delay in enumerate(self.delays, 1):
            if not pending or self.stop.wait(delay):
                return
            self.attempt = attempt
            again = []
            for path in pending:
                self.resume.wait()
                if self.stop.is_set():
                    return
                size = 0
                try:
                    st = os.lstat(path)
                    size = st.st_size
                    if not size and attempt < len(self.delays):
                        again.append(path)
                        continue
                    expected = scan_identity(st)
                    verdict = verify(Target(0, path, expected), self.address, self.stop, 120)
                    if verdict is None and not matches(os.lstat(path), expected):
                        verdict = FileChanged("Plik zmienił się po ponowieniu")
                except (OSError, ValueError) as exc:
                    verdict = exc
                except Exception as exc:
                    self.failure = str(exc)
                    return
                if isinstance(verdict, FileChanged) and attempt < len(self.delays):
                    again.append(path)
                else:
                    self.results.append((path, attempt, size, verdict))
            pending = again


class RetryWorker(QThread):
    """Jedna runda. GUI odbiera wyniki także podczas anulowania i zamykania okna."""

    def __init__(self, targets, settings, stop, cache, limit, previous=None):
        super().__init__()
        self.targets, self.settings, self.stop = targets, settings, stop
        self.cache, self.limit, self.previous = cache, limit, previous
        self.results = deque()
        self.stage = "Ładowanie sygnatur"
        self.active = ()
        self.pid = None
        self.failure = None

    def groups(self):
        sizes = Counter(t.expected[2] for t in self.targets if t.expected)
        groups = {}
        for target in self.targets:
            if self.stop.is_set():
                break
            key = target.index
            if self.cache and target.expected and sizes[target.expected[2]] > 1:
                try:
                    key = fingerprint(target, self.stop)
                except (OSError, ValueError):
                    pass  # bez skrótu wykonujemy osobne skanowanie
            groups.setdefault(key, []).append(target)
        return groups

    def scan_group(self, address, key, targets):
        source = None
        for pos, target in enumerate(targets):
            if self.stop.is_set():
                return
            try:
                if source is not None and matches(os.lstat(source.path), source.expected) \
                        and fingerprint(target, self.stop) == key and matches(os.lstat(target.path), target.expected):
                    result = Result(target, None, copied=True)
                else:
                    verdict = verify(target, address, self.stop, self.settings.seconds)
                    result = Result(target, verdict)
                    if verdict is None and isinstance(key, bytes):
                        source = target
                    if isinstance(verdict, LimitExceeded) and len(targets) > 1:
                        # Identyczne kopie trafią razem do kolejnej rundy. Nie nadajemy im OK.
                        self.results.extend(Result(t, verdict) for t in targets[pos:])
                        return
                if result.verdict is None and target.expected and self.cache:
                    try:
                        save_verified(self.cache, target)
                        result.saved = True
                    except (sqlite3.Error, OSError, OverflowError) as exc:
                        result.cache_error = str(exc)
            except (OSError, ValueError) as exc:
                if self.stop.is_set():
                    return
                result = Result(target, exc)
            self.results.append(result)

    def run(self):
        try:
            if self.previous:
                self.previous.join()
            if self.stop.is_set():
                return
            with engine(self.settings, self.stop) as (address, proc):
                self.pid = proc.pid
                self.stage = "Porównywanie kopii"
                todo = deque(self.groups().items())
                self.stage = "Analiza"
                jobs = {}
                with ThreadPoolExecutor(max_workers=self.settings.workers) as pool:
                    while (todo or jobs) and not self.stop.is_set():
                        if proc.poll() is not None:
                            raise OSError("Dodatkowy clamd zakończył pracę")
                        while todo and not self.stop.is_set() and len(jobs) < min(self.limit, self.settings.workers):
                            key, group = todo.popleft()
                            jobs[pool.submit(self.scan_group, address, key, group)] = group[0].path
                        self.active = tuple(jobs.values())
                        if not jobs:
                            self.stop.wait(.2)
                            continue
                        done, _ = wait(jobs, timeout=.2, return_when=FIRST_COMPLETED)
                        for job in done:
                            del jobs[job]
                            job.result()
                self.stage = "Zamykanie silnika"
        except Exception as exc:
            self.failure = str(exc)
        finally:
            self.active = ()
            self.pid = None
