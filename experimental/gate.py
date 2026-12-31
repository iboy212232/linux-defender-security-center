"""Symulator decyzji dla otwartego deskryptora. Nie przechwytuje uruchomień."""
from collections import OrderedDict
from contextlib import closing
import math
import os
import stat
import threading
import time

from .monitor import Session, limit_exceeded, version as identity

CLEAN, FOUND, UNKNOWN = "clean", "found", "unknown"


class ClamdEngine:
    """Adapter clamd: VERSION jako wersja bazy, FILDES w osobnej, krótkiej sesji."""
    def __init__(self, connector):
        self.connect = connector

    def version(self):
        with self.connect() as sock:
            sock.sendall(b"zVERSION\0")
            data = bytearray()
            while not data.endswith(b"\0"):
                block = sock.recv(1024)
                if not block or len(data) + len(block) > 4096:
                    raise OSError("Niepełna odpowiedź VERSION")
                data.extend(block)
            if not data.startswith(b"ClamAV ") or data.count(0) != 1:
                raise OSError("Niepoprawna wersja")
            return bytes(data)

    def scan(self, fd):
        with closing(Session(self.connect)) as session:
            return session.scan(fd)


class Gate:
    """Silnik musi obsługiwać równoległe wywołania version() i scan(fd).

    Polityka dotyczy tylko braku werdyktu w działającym symulatorze.
    Po close() żadne wywołanie nie daje zgody.
    """

    def __init__(self, engine, *, timeout=.5, workers=2, policy="open", cooldown=5.0,
                 clock=None, cache_size=4096, max_bytes=100 * 1024**2):
        if (policy not in ("open", "closed") or type(workers) is not int or workers < 1
                or not math.isfinite(timeout) or not 0 < timeout <= threading.TIMEOUT_MAX
                or not math.isfinite(cooldown) or cooldown < 0
                or type(cache_size) is not int or cache_size < 0 or max_bytes < 1):
            raise ValueError("Nieprawidłowa konfiguracja")
        self.engine, self.timeout, self.policy, self.cooldown = engine, timeout, policy, cooldown
        self.clock = clock or time.monotonic
        self.slots = threading.BoundedSemaphore(workers)
        self.cache_size = cache_size
        self.max_bytes = max_bytes
        self.cache = OrderedDict()
        self.down_until = 0.0
        self.db_seen = None
        self.lock = threading.Lock()
        self.closed = False
        self.waiters = set()

    def close(self):
        with self.lock:
            self.closed = True
            self.cache.clear()
            for waiter in self.waiters:
                waiter.set()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def decide(self, fd):
        verdict, reason = self.verdict(fd)
        allow = verdict == CLEAN or (verdict == UNKNOWN and self.policy == "open" and reason != "closed")
        return dict(allow=allow, verdict=verdict, reason=reason)

    def verdict(self, fd):
        # Osobny zegar dla terminu. Zegar testowy steruje tylko okresem zawieszenia.
        deadline = time.monotonic() + self.timeout
        done = threading.Event()
        result = []
        with self.lock:
            if self.closed:
                return UNKNOWN, "closed"
            busy = "engine_suspended" if self.clock() < self.down_until else None
            if busy is None and not self.slots.acquire(blocking=False):
                busy = "overloaded"
            if busy is None:
                copy = None
                try:
                    copy = os.dup(fd)
                    # Ograniczona liczba pracowników bez kolejki. Zablokowany silnik
                    # zajmuje miejsce aż do powrotu, ale nie zatrzymuje wyjścia procesu.
                    thread = threading.Thread(target=self._worker, name="gate", daemon=True,
                                              args=(copy, deadline, done, result))
                    thread.start()
                except (OSError, RuntimeError):
                    self.slots.release()
                    if copy is not None:
                        os.close(copy)
                    return UNKNOWN, "resource_error"
                self.waiters.add(done)
        if busy:
            return self._known(fd, busy)

        done.wait(max(0, deadline - time.monotonic()))
        with self.lock:
            self.waiters.discard(done)
            if self.closed:
                return UNKNOWN, "closed"
            if not result:
                # Wolny skan to nie awaria. Silnik nie jest wstrzymywany, a wynik
                # trafi do pamięci po zakończeniu. Zawieszenie ogranicza liczba miejsc.
                return UNKNOWN, "timeout"
            return result[0][:2]

    def _known(self, fd, busy):
        """Przy wstrzymaniu lub przeciążeniu: werdykt z pamięci dla ostatniej znanej bazy."""
        try:
            # shortcut: fstat w wątku wywołującym; na FUSE może czekać. Bramka dotyczy plików lokalnych.
            key = identity(os.fstat(fd))
        except OSError:
            return UNKNOWN, busy
        with self.lock:
            if self.closed:
                return UNKNOWN, "closed"
            hit = self.cache.get(key[:2])
            if hit and hit[0] == key and hit[1] == self.db_seen:
                self.cache.move_to_end(key[:2])
                return hit[2], "cached_unconfirmed"
        return UNKNOWN, busy

    def _worker(self, fd, deadline, done, result):
        try:
            outcome = self._check(fd, deadline)
        except Exception:
            # Nie przenoś treści wyjątku adaptera ani prywatnych nazw do raportu.
            outcome = UNKNOWN, "engine_down", None
        try:
            verdict, reason, entry = outcome
            with self.lock:
                if reason == "engine_down":
                    self.down_until = self.clock() + self.cooldown
                # Także spóźniony wynik: tożsamość i baza zostały sprawdzone po skanie.
                if entry is not None and self.cache_size and not self.closed:
                    key, db = entry
                    self.cache[key[:2]] = key, db, verdict
                    self.cache.move_to_end(key[:2])
                    if len(self.cache) > self.cache_size:
                        self.cache.popitem(last=False)
            result.append(outcome)
        finally:
            try:
                os.close(fd)
            finally:
                self.slots.release()
                done.set()

    def _check(self, fd, deadline):
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            return UNKNOWN, "nonregular", None
        if info.st_size > self.max_bytes:
            return UNKNOWN, "limits_exceeded", None
        key = identity(info)
        db = self.engine.version()
        if db is None:
            return UNKNOWN, "engine_down", None
        with self.lock:
            if self.closed or time.monotonic() >= deadline:
                return UNKNOWN, "timeout", None
            self.db_seen = db
            hit = self.cache.get(key[:2])
        if hit and hit[0] == key and hit[1] == db:
            verdict, reason = hit[2], "cached"
        else:
            found = self.engine.scan(fd)
            if limit_exceeded(found):
                return UNKNOWN, "limits_exceeded", None
            if self.closed:
                return UNKNOWN, "closed", None
            verdict, reason = (FOUND if found else CLEAN), "scanned"
        if self.engine.version() != db:
            return UNKNOWN, "db_changed_during_scan", None
        # Także dla trafienia w cache. Po ostatnim wywołaniu silnika.
        if identity(os.fstat(fd)) != key:
            return UNKNOWN, "changed_during_scan", None
        return verdict, reason, (key, db)
