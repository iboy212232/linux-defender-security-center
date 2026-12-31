"""Wyszukiwanie plików i skanowanie przez gniazdo clamd."""
import hashlib
import os
import re
import socket
import sqlite3
import stat
import time
from array import array
from pathlib import Path
from threading import Event

from PyQt6.QtCore import QThread, pyqtSignal

# nie skanujemy: pseudo-systemy plików, dyski zewnętrzne, kontenery, własna kwarantanna
MEDIA_ROOTS = {"/run", "/mnt", "/media"}
SCAN_SKIP = ["/proc", "/sys", "/dev", "/run", "/media", "/mnt", "/sysroot", "/var/quarantine",
             "/var/lib/docker", "/var/lib/containers"]
MAX_SIZE = 100 * 1024 * 1024  # domyślny MaxFileSize clamd – większe i tak są pomijane
# Czysty wynik pliku obowiązuje tyle czasu: nowe sygnatury mogą wykryć stary plik.
CLEAN_FOR = 14 * 24 * 3600
# Bez AlertExceedsMax clamd po MaxScanTime zwraca „OK” z niepełnej analizy. Tak wolnego OK nie zapamiętujemy.
# shortcut: zakłada domyślny MaxScanTime 120 s; czytać go z scan.conf, jeśli ktoś go zmieni.
SLOW_OK = 100
# clamd mierzy ReadTimeout od polecenia, również w trakcie analizy FILDES.
SESSION_PING = 45
# Pamięć tylko dla lokalnych dysków: na nośniku przygotowanym gdzie indziej czasy i i-węzły da się podrobić.
LOCAL_FS = {"btrfs", "ext4", "ext3", "xfs", "f2fs", "bcachefs"}
NO_IDENTITY = (0, 0, 0, 0)  # plik bez zaufanej tożsamości: skanowany, nigdy zapamiętany
INT64 = range(-2**63, 2**63)


def local_mounts(mountinfo="/proc/self/mountinfo"):
    """Punkty montowania z informacją, czy wolno na nich używać pamięci czystych wyników.

    Na btrfs st_dev pliku różni się od urządzenia w mountinfo, więc dopasowujemy po ścieżce."""
    mounts = []
    try:
        lines = Path(mountinfo).read_text(errors="replace").splitlines()
    except OSError:
        return mounts
    for line in lines:
        fields = line.split()
        try:
            fstype = fields[fields.index("-") + 1]
            point = fields[4].replace("\\040", " ")
        except (ValueError, IndexError):
            continue
        local = fstype in LOCAL_FS and not any(
            point == root or point.startswith(root + "/") for root in MEDIA_ROOTS)
        mounts.append((point, local))
    return mounts


def mount_is_local(mounts, path):
    """Najgłębszy punkt montowania zawierający ścieżkę decyduje (późniejszy wpis przesłania wcześniejszy)."""
    best, local = "", False
    for point, ok in mounts:
        inside = path == point or path.startswith(point.rstrip("/") + "/")
        if inside and len(point) >= len(best):
            best, local = point, ok
    return local


def file_identity(st):
    """(dev, ino, mtime_ns, ctime_ns) albo NO_IDENTITY, gdy wartości nie mieszczą się w 64 bitach."""
    values = (st.st_dev, st.st_ino, st.st_mtime_ns, st.st_ctime_ns)
    return values if all(v in INT64 for v in values) and st.st_dev and st.st_ino else NO_IDENTITY


def fresh(dev, ino, scanned, now):
    # Stały rozrzut dla danego pliku, także dla wpisów sprzed aktualizacji.
    lifetime = CLEAN_FOR - hash((dev, ino)) % (4 * 86400 + 1)
    return now - lifetime < scanned <= now


def scan_identity(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def matches(info, expected):
    return expected is not None and scan_identity(info) == tuple(expected)


def digest_fd(fd, size, stop):
    # pread nie przesuwa pozycji deskryptora przekazywanego clamd.
    sha = hashlib.sha256()
    offset = 0
    while offset < size:
        if stop.is_set():
            raise InterruptedError("Anulowano")
        block = os.pread(fd, min(size - offset, 1024 * 1024), offset)
        if not block:
            return None
        sha.update(block)
        offset += len(block)
    return sha.digest()


def clean_cache(path):
    """Połączenie z pamięcią czystych wyników: obiekt (urządzenie, i-węzeł) i jego wersja ze skanu."""
    db = sqlite3.connect(path, timeout=5)
    db.execute("""CREATE TABLE IF NOT EXISTS clean (dev INTEGER, ino INTEGER, size INTEGER,
                  mtime INTEGER, ctime INTEGER, scanned REAL, PRIMARY KEY (dev, ino)) WITHOUT ROWID""")
    db.execute("""CREATE TABLE IF NOT EXISTS digests (dev INTEGER, ino INTEGER, scanned REAL,
                  version TEXT, digest BLOB, PRIMARY KEY (dev, ino)) WITHOUT ROWID""")
    db.execute("""CREATE TABLE IF NOT EXISTS limits (dev INTEGER, ino INTEGER, size INTEGER,
                  mtime INTEGER, ctime INTEGER, seen REAL, PRIMARY KEY (dev, ino)) WITHOUT ROWID""")
    return db


def forget(path, keys):
    """Usuń (dev, ino) z pamięci. Gdy się nie uda, usuń całą pamięć: lepiej skanować wszystko."""
    keys = [key for key in keys if key and key[:2] != (0, 0)]
    if not keys or not path.exists():
        return
    try:
        with clean_cache(path) as db:
            db.executemany("DELETE FROM clean WHERE dev=? AND ino=?", (tuple(key[:2]) for key in keys))
        db.close()
    except (sqlite3.Error, OverflowError):
        path.unlink(missing_ok=True)


def prepare_cache(path):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    os.close(fd)


def store_clean(path, rows, now=None, *, limits=(), digests=(), version=None):
    """rows: (dev, ino, size, mtime_ns, ctime_ns) z listy plików, czyli sprzed skanu. Jeśli plik
    zmienił się w trakcie, zapisana wersja nie pasuje już do pliku i następny skan go sprawdzi."""
    now = time.time() if now is None else now
    prepare_cache(path)
    with clean_cache(path) as db:
        db.executemany("INSERT OR REPLACE INTO clean VALUES (?, ?, ?, ?, ?, ?)",
                       ((*row, now) for row in rows))
        db.execute("DELETE FROM clean WHERE scanned < ?", (now - CLEAN_FOR,))
        db.executemany("INSERT OR REPLACE INTO limits VALUES (?, ?, ?, ?, ?, ?)",
                       ((*row, now) for row in limits))
        db.execute("DELETE FROM limits WHERE seen < ? OR EXISTS "
                   "(SELECT 1 FROM clean WHERE clean.dev=limits.dev AND clean.ino=limits.ino)", (now - CLEAN_FOR,))
        if version:
            db.executemany("INSERT OR REPLACE INTO digests VALUES (?, ?, ?, ?, ?)",
                           ((dev, ino, now, version, digest) for dev, ino, digest in digests))
        db.execute("DELETE FROM digests WHERE NOT EXISTS (SELECT 1 FROM clean WHERE "
                   "clean.dev=digests.dev AND clean.ino=digests.ino AND clean.scanned=digests.scanned)")
    db.close()


def omission(path, reason):
    # Nazwy spoza UTF-8 nie mogą wprowadzać surogatów do Qt ani eksportu.
    return {"path": os.fsencode(path).decode("utf-8", "backslashreplace"), "reason": reason}


class Walker(QThread):
    """Zbiera pliki do skanu (z wykluczeniami; opcjonalnie tylko zmienione po `since`)."""
    progress = pyqtSignal(int)

    def __init__(self, roots, skip, since, target, usb=(), cache=None, version=None):
        super().__init__()
        self.roots, self.since, self.target = roots, since, target
        self.cache, self.lookup = cache, None  # pamięć czystych wyników albo None
        self.cached = 0  # pominięte: niezmienione od czystego skanu
        self.version = version
        self.digests = {}  # rozmiar -> zbiór SHA-256 potwierdzonych w tej wersji bazy
        self.limits = set()
        self.deferred = []
        self.tail = None
        self.mounts, self.trusted = [], {}  # punkty montowania i decyzja dla każdego st_dev
        self.ident = array("q")  # (dev, ino, mtime_ns, ctime_ns) każdego pliku z listy
        self.user_skip = {os.path.realpath(path) for path in skip}
        self.skip = self.user_skip.union(SCAN_SKIP)
        self.usb = usb
        self.total = self.errors = self.denied = 0
        self.omissions = []
        self.sizes = array("I")  # 4 bajty na plik zamiast drugiego stat()
        self.failure = None
        self.resume = Event()
        self.resume.set()

    @property
    def omitted(self):
        return len(self.omissions)

    def inaccessible_path(self, exc):
        if isinstance(exc, PermissionError):
            self.denied += 1
        elif not isinstance(exc, FileNotFoundError):
            self.errors += 1

    def add_file(self, stream, path):
        try:
            st = os.lstat(path)
        except OSError as exc:
            self.inaccessible_path(exc)
            return
        if not stat.S_ISREG(st.st_mode) or not st.st_size:
            return
        if st.st_size > MAX_SIZE:
            self.omissions.append(omission(path, f"Rozmiar {st.st_size} B przekracza limit {MAX_SIZE // 2**20} MiB"))
            return
        if "\n" in path or "\r" in path:
            self.omissions.append(omission(path, "Ścieżka zawiera znak końca wiersza (CR lub LF)"))
            return
        if self.since and max(st.st_mtime, st.st_ctime) <= self.since:
            return
        trusted = self.trusted.get(st.st_dev)
        if trusted is None:
            trusted = self.trusted[st.st_dev] = mount_is_local(self.mounts, os.path.realpath(os.path.dirname(path)))
        ident = file_identity(st) if trusted else NO_IDENTITY
        if self.lookup and ident != NO_IDENTITY:
            try:
                row = self.lookup.execute("SELECT size, mtime, ctime, scanned FROM clean WHERE dev=? AND ino=?",
                                          (st.st_dev, st.st_ino)).fetchone()
            except (sqlite3.Error, OverflowError):
                row = None  # błąd pamięci: plik idzie do skanu
            if row and row[:3] == (st.st_size, st.st_mtime_ns, st.st_ctime_ns) \
                    and fresh(st.st_dev, st.st_ino, row[3], self.started):
                self.cached += 1
                return
        if not os.access(path, os.R_OK):
            self.denied += 1
            return
        if (*ident, st.st_size) in self.limits:
            self.deferred.append((path, ident, st.st_size))
            return
        self.enqueue(stream, path, ident, st.st_size)

    def enqueue(self, stream, path, ident, size):
        # Najpierw dane pliku: bufor strumienia może trafić do skanera przed jawnym flush().
        self.sizes.append(size)
        self.ident.extend(ident)
        stream.write(os.fsencode(path) + b"\n")
        self.total += 1
        if self.total == 200 or self.total % 2000 == 0:
            stream.flush()
            self.progress.emit(self.total)

    def run(self):
        self.started = time.time()
        # Skan nośnika USB nie korzysta z pamięci w ogóle; w innych skanach tylko lokalne dyski.
        self.mounts = [] if self.usb else local_mounts()
        try:
            # Tylko odczyt: brak pamięci albo jej błąd oznacza zwykły pełny skan.
            if self.cache is not None and self.cache.exists():
                self.lookup = sqlite3.connect(f"file:{self.cache}?mode=ro", uri=True, timeout=5)
                self.lookup.execute("SELECT 1 FROM clean LIMIT 1")
        except sqlite3.Error:
            self.lookup = None
        if self.lookup:
            try:
                self.limits = set(self.lookup.execute("SELECT dev,ino,mtime,ctime,size FROM limits WHERE seen>?",
                                                      (self.started - CLEAN_FOR,)))
                if self.version:
                    for dev, ino, size, scanned, digest in self.lookup.execute(
                            "SELECT dev,ino,size,scanned,digest FROM digests JOIN clean USING(dev,ino,scanned) "
                            "WHERE version=?", (self.version,)):
                        if fresh(dev, ino, scanned, self.started):
                            self.digests.setdefault(size, set()).add(digest)
            except (sqlite3.Error, TypeError, ValueError):
                self.digests.clear()  # starsza baza lub brak dodatkowych tabel
        try:
            self.walk()
        except Exception as exc:  # błąd listy to nieudany skan, nie zawieszone wyszukiwanie
            self.failure = f"Nie udało się utworzyć listy plików: {exc}"
        finally:
            if self.lookup:
                self.lookup.close()

    def walk(self):
        try:
            with self.target.open("wb") as stream:
                # Usuń powtórzenia przy upuszczeniu folderu i jego zawartości.
                roots = set()
                for path in self.roots:
                    if os.path.islink(path):
                        self.omissions.append(omission(path, "Wybrana ścieżka jest dowiązaniem symbolicznym"))
                        continue
                    roots.add(Path(os.path.realpath(path)))
                for top in sorted(roots):
                    if roots.intersection(top.parents):
                        continue
                    blocked = self.skip.intersection(map(str, (top, *top.parents)))
                    if any(top.is_relative_to(mount) for mount in self.usb):
                        blocked -= MEDIA_ROOTS - self.user_skip
                    if blocked:
                        self.omissions.append(omission(top, "Wybrana ścieżka objęta wykluczeniem"))
                        continue
                    self.resume.wait()
                    if self.isInterruptionRequested():
                        return
                    try:
                        mode = top.lstat().st_mode
                    except OSError:
                        self.errors += 1
                        continue
                    if not stat.S_ISDIR(mode):
                        self.add_file(stream, str(top))
                        continue
                    for base, dirs, names in os.walk(str(top), onerror=self.inaccessible_path):
                        self.resume.wait()
                        if self.isInterruptionRequested():
                            return
                        dirs[:] = [d for d in dirs if os.path.join(base, d) not in self.skip]
                        for name in names:
                            if not self.resume.is_set():
                                self.resume.wait()
                            if self.isInterruptionRequested():
                                return
                            self.add_file(stream, os.path.join(base, name))
                if self.deferred:
                    self.tail = self.total
                    for path, ident, size in self.deferred:
                        if self.isInterruptionRequested():
                            return
                        self.enqueue(stream, path, ident, size)
                    self.deferred.clear()
        except OSError as exc:
            self.failure = f"Nie udało się utworzyć listy plików: {exc}"


class FileChanged(ValueError):
    """Skan aktualnej wersji trzeba powtórzyć po zakończeniu bieżącej kolejki."""


class LimitExceeded(ValueError):
    pass


def direct_scan(address, paths, stop, expected=None, verified=None, digests=None, learned=None, reused=None,
                *, retry_seconds=None):
    """Jedno oczekujące FILDES na sesję. Plik identyfikujemy numerem odpowiedzi.

    expected[i]: (dev, ino, rozmiar, mtime_ns, ctime_ns) z listy albo None. Gdy fstat deskryptora
    przekazanego do clamd zgadza się z nim przed analizą i po niej, a wynik to OK, numer pliku
    trafia do verified: tylko taki wynik wolno zapamiętać jako czysty.
    Gdy podano digests, learned zbiera nowe skróty, a reused indeksy kopii bez ponownej analizy."""
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(3)
        sock.connect(address)
        sock.settimeout(0.25)

        number = 1
        deadline = retry_seconds + 60 if retry_seconds else 300
        slow_ok = retry_seconds - 5 if retry_seconds else SLOW_OK

        def reply(keep_alive=False):
            nonlocal number
            expected = number
            data = bytearray()
            answer = ping = None
            start = time.monotonic()
            next_ping = start + SESSION_PING
            # PONG nie przedłuża limitu oczekiwania na werdykt.
            while answer is None or ping is not None:
                if stop.is_set():
                    raise InterruptedError("Anulowano")
                if time.monotonic() - start > deadline:
                    raise TimeoutError("Brak odpowiedzi clamd")
                try:
                    block = sock.recv(4096)
                except TimeoutError:
                    if keep_alive and ping is None and time.monotonic() >= next_ping:
                        sock.sendall(b"zPING\0")
                        number += 1
                        ping = number
                        next_ping = time.monotonic() + SESSION_PING
                    continue
                if not block:
                    raise OSError(f"Niepełna odpowiedź clamd po {time.monotonic() - start:.1f} s")
                data.extend(block)
                if len(data) > 65536:
                    raise OSError("Zbyt długa odpowiedź clamd")
                # Wynik i PONG mogą przyjść w dowolnej kolejności, także w jednym odczycie.
                while b"\0" in data:
                    record, _, data = data.partition(b"\0")
                    if ping is not None and record == f"{ping}: PONG".encode():
                        ping = None
                    elif answer is None and record.startswith(f"{expected}: ".encode()):
                        answer = bytes(record.partition(b": ")[2])
                    else:
                        raise OSError("Błędny numer odpowiedzi clamd")
                # Ten błąd serwera zawsze kończy się LF, nawet w trybie z.
                if data.startswith(b"COMMAND READ TIMED OUT\n"):
                    raise TimeoutError("clamd zamknął sesję po przekroczeniu ReadTimeout")
            if data:
                raise OSError("Nadmiarowe dane w odpowiedzi clamd")
            return answer

        sock.sendall(b"zIDSESSION\0zPING\0")
        if reply() != b"PONG":
            raise OSError("Brak obsługi sesji clamd")
        for index, path in enumerate(paths):
            if stop.is_set():
                raise InterruptedError("Anulowano")
            try:
                fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            except OSError as exc:
                yield exc
                continue
            try:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_SIZE:
                    yield ValueError("Ścieżka nie wskazuje już zwykłego pliku w limicie rozmiaru")
                    continue
                want = expected[index] if expected else None
                # Pusty plik może otrzymać OK tylko po przekazaniu stabilnej wersji do clamd.
                if not info.st_size and not (retry_seconds and matches(info, want)):
                    yield FileChanged("Plik opróżniono od rozpoczęcia skanu")
                    continue
                digest = None
                if (digests is not None and info.st_size >= 256 * 1024 and matches(info, want)
                        and (info.st_size in digests or path.lower().endswith(
                            (b".jar", b".apk", b".msi", b".exe", b".zip", b".dll")))):
                    try:
                        digest = digest_fd(fd, info.st_size, stop)
                    except InterruptedError:
                        raise
                    except OSError:
                        pass  # problem z haszowaniem nie wyklucza zwykłego skanu
                    if (digest and digest in digests.get(info.st_size, ())
                            and matches(os.fstat(fd), want)):
                        reused.append(index)
                        yield None
                        continue
                sent = time.monotonic()
                sock.sendall(b"zFILDES\0")
                if socket.send_fds(sock, [b"\0"], [fd]) != 1:
                    raise OSError("Nie przekazano pliku do clamd")
                number += 1
                answer = reply(keep_alive=True)
                slow = time.monotonic() - sent >= slow_ok
                after = os.fstat(fd)
                same = matches(info, want) and matches(after, want)
            finally:
                os.close(fd)
            match = re.fullmatch(rb"fd\[\d+\]: (OK|.+ FOUND)", answer)
            if not match and answer.endswith(b" ERROR"):
                # Błąd jednego pliku (np. brak pamięci w clamd): sesja trwa dalej, plik bez wyniku.
                yield OSError(answer.decode(errors="replace")[:200])
                continue
            if not match:
                raise OSError(answer.decode(errors="replace")[:200])
            if match[1].startswith(b"Heuristics.Limits.Exceeded"):
                yield LimitExceeded("Przekroczony limit analizy, brak werdyktu: " + match[1].decode(errors="replace").removesuffix(" FOUND"))
            elif retry_seconds and match[1].startswith(b"Heuristics.Encrypted"):
                yield ValueError("Zaszyfrowana zawartość, brak werdyktu")
            elif match[1] == b"OK" and (scan_identity(info) != scan_identity(after)
                                        or (want is not None and not same)):
                yield FileChanged("Plik zmienił się od rozpoczęcia skanu")
            elif retry_seconds and match[1] == b"OK" and slow:
                yield LimitExceeded("Odpowiedź przy granicy czasu analizy")
            else:
                if match[1] == b"OK" and same and not slow and verified is not None:
                    verified.append(index)
                    if digest:
                        learned[index] = digest
                        digests.setdefault(info.st_size, set()).add(digest)
                yield None if match[1] == b"OK" else os.fsdecode(path) + ": " + match[1].decode(errors="replace")
        try:
            sock.sendall(b"zEND\0")
        except OSError:
            pass  # odebrano już komplet wyników


def bounded_count(sizes, start, count):
    size = 0
    for i, length in enumerate(sizes[start:start + count]):
        if i and size + length > 16 * 1024 * 1024:
            return i
        size += length
    return count
