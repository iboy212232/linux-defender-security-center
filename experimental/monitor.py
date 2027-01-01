"""Prototyp powiadomień po zapisie. Brak autostartu, blokowania i kwarantanny."""
from collections import Counter, OrderedDict
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from contextlib import ExitStack, contextmanager
from queue import SimpleQueue
from threading import Lock
import ctypes
import errno
import json
import os
import re
import resource
import select
import socket
import stat
import struct
import time
import tempfile
from pathlib import Path

# linux/inotify.h
CLOSE_WRITE, MOVED_TO, CREATE = 8, 128, 256
DELETE_SELF, MOVE_SELF, OVERFLOW, IGNORED = 1024, 2048, 16384, 32768
ISDIR = 0x40000000
EVENT = struct.Struct("=iIII")
LIBC = ctypes.CDLL(None, use_errno=True)
DIR = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY


def checked(value):
    if value < 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))
    return value


GAP_KEYS = {errno.EACCES: "gap_access", errno.EXDEV: "gap_device",
            errno.ENOTDIR: "gap_notdir", errno.ELOOP: "gap_link"}

STATUS_FIELDS = (*GAP_KEYS.values(), "invocation", "observing", "watched_dirs", "coverage", "coverage_gaps", "events_lost",
                 "lost_reasons", "unresolved_scans", "pending", "deferred", "assigned", "found", "muted",
                 "limits_exceeded", "unresolved_causes", "excluded", "quarantined", "quarantine_failed", "aborted", "error",
                 "db_time", "db_unknown", "engine_unreachable", "missing_controllers", "root", "exclusions", "exclusions_digest")


def write_status(path, state, **extra):
    """Publikuj tylko agregaty w prywatnym katalogu poza obserwowanym drzewem."""
    fields = dict(state, **extra)
    data = {k: fields[k] for k in STATUS_FIELDS if k in fields}
    data["time"] = time.time()
    write_private(path, data)


def write_private(path, data):
    path = Path(path)
    path.parent.mkdir(mode=0o700, exist_ok=True)
    info = path.parent.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise PermissionError('The status directory must be private')
    with tempfile.NamedTemporaryFile(dir=path.parent, mode="w", delete=False) as tmp:
        try:
            json.dump(data, tmp, allow_nan=False)
            tmp.close()
            os.replace(tmp.name, path)
        finally:
            Path(tmp.name).unlink(missing_ok=True)


# Przyczyny skanów plików bez werdyktu. Błędy katalogów liczy osobno incomplete_dirs.
CAUSES = ("limits", "changed", "timeout", "engine", "access", "other")


def cause(exc):
    if exc.errno == errno.EFBIG:
        return "limits"
    if exc.errno == errno.ESTALE:
        return "changed"
    if isinstance(exc, TimeoutError) or exc.errno == errno.ETIMEDOUT:
        return "timeout"
    if isinstance(exc, ConnectionError) or exc.errno in (errno.ENOBUFS, errno.EAGAIN, errno.ENOTCONN):
        return "engine"
    if exc.errno in (errno.EACCES, errno.EPERM):
        return "access"
    return "other"


def limit_exceeded(verdict):
    return isinstance(verdict, str) and verdict.startswith("Heuristics.Limits.Exceeded")


def version(st):
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


class Session:
    """Jedno FILDES naraz. Po błędzie sesja nie nadaje się do ponownego użycia."""
    def __init__(self, connect, timeout=3):
        self.connect = connect
        self.timeout = timeout
        self.sock = None
        self.connections = 0
        self.aborted = False

    def close(self):
        if self.sock is not None:
            self.sock.close()
            self.sock = None

    def abort(self):
        # Obudź wątek czekający w recv. Zamknięcie gniazda robi sam wątek po błędzie.
        self.aborted = True
        sock = self.sock
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def reply(self, timeout=None):
        deadline = time.monotonic() + (self.timeout if timeout is None else timeout)
        data = bytearray()
        while not data.endswith(b"\0"):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError('No response Clamd')
            self.sock.settimeout(remaining)
            block = self.sock.recv(4096)
            if not block:
                raise ConnectionResetError('Closed session')
            data.extend(block)
            if len(data) > 65536:
                raise OSError(errno.EPROTO, 'Too long to answer.')
        prefix = f"{self.number}: ".encode()
        if not data.startswith(prefix) or data.count(0) != 1:
            raise OSError(errno.EPROTO, 'Invalid session frame')
        return bytes(data[len(prefix):-1])

    def scan(self, fd, *, reply_timeout=None):
        try:
            if self.aborted:
                raise OSError(errno.ECANCELED, 'Session interrupted')
            if self.sock is None:
                self.sock = self.connect()
                if self.aborted:
                    raise OSError(errno.ECANCELED, 'Connection interrupted')
                self.connections += 1
                self.sock.settimeout(self.timeout)
                self.sock.sendall(b"zIDSESSION\0zPING\0")
                self.number = 1
                if self.reply(reply_timeout) != b"PONG":
                    raise OSError(errno.EPROTO, 'No PONG')
            self.sock.settimeout(self.timeout)
            self.sock.sendall(b"zFILDES\0")
            if socket.send_fds(self.sock, [b"\0"], [fd]) != 1:
                raise OSError(errno.EIO, 'File descriptor was not passed')
            self.number += 1
            reply = self.reply(reply_timeout)
            match = re.fullmatch(rb"fd\[\d+\]: (OK|.+ FOUND)", reply)
            if not match:
                raise OSError(errno.EPROTO, 'No verdict')
            return None if match[1] == b"OK" else match[1].decode(errors="replace")
        except OSError:
            self.close()
            raise


ARCHIVES = (b".zip", b".7z", b".rar", b".tar", b".gz", b".bz2", b".xz", b".tgz",
            b".zst", b".iso", b".cab", b".jar", b".rpm", b".deb")
ARCHIVE_TIMEOUT = 180
# Odstęp przed próbą, czas na odpowiedź dla pliku zwykłego i kosztownego.
TIMEOUT_RETRIES = ((5, 15, 210), (30, 60, 240), (120, 180, 300))


# Duży plik danych zmieniany co chwilę (np. indeks, baza) skanujemy najwyżej raz na odstęp:
# ostatnia wersja i tak trafia do analizy po jego upływie. Bez odstępu: pliki wykonywalne, skrypty,
# archiwa i pakiety oraz nowy obiekt pod tą samą ścieżką (podmiana przez rename).
COOLDOWN_BYTES = 100 * 1024**2


def executable(name, mode):
    lower = name.lower()
    return bool(mode & 0o111) or lower.endswith(PRIORITY) or b".so." in lower


def expensive(path, version_info):
    return path[-1].lower().endswith(ARCHIVES) or version_info[2] >= 8 * 1024**2


PRIORITY = (b".sh", b".bash", b".py", b".pl", b".js", b".ps1", b".vbs", b".desktop",
            b".so", b".dll", b".exe", b".appimage", b".jar", b".docm", b".xlsm", b".pptm",
            # Etap 6: formaty z makrami i skrypty Windows, których bramka exec nie obejmuje.
            b".doc", b".xls", b".ppt", b".dotm", b".xltm", b".odt", b".ods", b".odp", b".rtf",
            b".bat", b".cmd", b".hta", b".msi", b".lnk", b".wsf")


class LoadLimit:
    """Podczas serii zapisów lub obciążenia CPU przydzielaj tylko jedną sesję."""
    def __init__(self):
        self.window = self.burst_until = self.next_sample = 0
        self.events = 0
        self.last = None
        self.busy = False

    def record(self, now):
        if now >= self.window:
            self.window = now + .1
            self.events = 0
        self.events += 1
        if self.events >= 32:
            self.burst_until = now + .2

    def limit(self, now):
        if now < self.burst_until:
            return 1
        if now >= self.next_sample:
            self.next_sample = now + .5
            try:
                with open("/proc/stat") as stream:
                    ticks = list(map(int, stream.readline().split()[1:9]))
                total, idle = sum(ticks), ticks[3]
            except (OSError, ValueError, IndexError):
                self.busy = True
                self.last = None
                return 1
            if self.last and total > self.last[0]:
                fraction = (idle-self.last[1]) / (total-self.last[0])
                self.busy = fraction < (.4 if self.busy else .25)
            self.last = total, idle
        return 1 if self.busy else 2


class Monitor:
    """Wywołujący steruje cyklem step(). Każdy pracownik ma własną sesję."""
    def __init__(self, root, session, report, *, capacity=16384, max_dirs=2048,
                 max_bytes=100*1024**2, extra_sessions=(), incremental=False,
                 automatic_rescan=True, eco=False, quiet=True, grouped=True, archive_budget=None,
                 archive_session=None, compact=False, exclude=(), review=None, versions=False, cooldown=0,
                 retry_timeouts=False):
        self.review = review
        # cooldown (s): odstęp między skanami dużych plików danych. 0 = bez odstępu.
        self.cooldown = cooldown
        self.big_started = {}  # ścieżka -> (początek skanu z werdyktem, st_dev, st_ino)
        self.deferred = {}  # ścieżka -> termin powrotu do kolejki
        # Pliki obecnie bez werdyktu: ścieżka -> przyczyna. Późniejszy wynik albo zniknięcie pliku usuwa wpis.
        self.open_unresolved = {}
        self.retry_timeouts = retry_timeouts
        self.timeout_jobs = {}  # ścieżka -> (wersja, liczba rozpoczętych ponowień, termin)
        self.next_retry_check = 0
        # versions: wykrycie niesie wersję obiektu ze skanu (dla kwarantanny).
        self.versions = versions
        if min(capacity, max_dirs, max_bytes) < 1:
            raise ValueError('The limits must be positive.')
        # Względne ścieżki jako krotki komponentów bajtowych. Wykluczony katalog to całe poddrzewo.
        self.exclude = frozenset(tuple(item) for item in exclude)
        if () in self.exclude or any(not item or b"/" in item or item in (b".", b"..")
                                     for path in self.exclude for item in path):
            raise ValueError('Incorrect exclusion')
        self.eco = LoadLimit() if eco else None
        self.quiet = eco and quiet
        self.grouped = eco and grouped
        self._parents = {}
        self._batch = None
        self.urgent = OrderedDict()
        self.archives = OrderedDict()
        self.regular = OrderedDict()
        self.archive_path = None
        self.archive_session = archive_session
        self.compact = eco and grouped and compact
        self.archive_budget = archive_budget
        self.urgent_until = 0
        self.streak = 0
        self.root = root
        self.session = session
        self.sessions = [session, *extra_sessions]
        if archive_session is not None and (not eco or any(archive_session is s for s in self.sessions)):
            raise ValueError('Archives require a separate session in eco mode')
        if len(self.sessions) > 4 or len(set(map(id, self.sessions))) != len(self.sessions):
            raise ValueError('1–4 independent sessions are required')
        self.available = list(reversed(self.sessions))
        self.pool = None
        self.latency = 0.0
        self.running = {}
        self.inflight = set()
        self.lock = Lock()
        self.results = SimpleQueue()
        self.report = report
        self.capacity = capacity
        self.max_dirs = max_dirs
        self.incremental = incremental
        self.automatic_rescan = automatic_rescan
        self.todo = OrderedDict()
        self.cursor = None
        self.started_ns = None
        self.tree_next = 0
        self.paced = bool(self.incremental and self.eco and not self.automatic_rescan)
        self.unfinished = 0
        self.max_bytes = max_bytes
        # Kolejność w eco zapewniają oddzielne kolejki regular i archives.
        self.pending = {} if self.compact else OrderedDict()
        self.stats = Counter()
        self.recheck = self.closing = False
        self.notify = self.base = -1
        self.limit = resource.getrlimit(resource.RLIMIT_NOFILE)[0]

    def __enter__(self):
        if os.geteuid() == 0:
            raise PermissionError('Prototype does not support root startup')
        self.base = os.open(self.root, DIR)
        try:
            self.device = os.fstat(self.base).st_dev
            self.started_ns = time.time_ns()
            self.reset_watches()
            self.advance_tree()
            if not self.incremental:
                while self.indexing:
                    self.advance_tree()
            self.sample_fds()
            if self.eco or len(self.sessions) > 1:
                self.pool = ThreadPoolExecutor(max_workers=len(self.sessions), thread_name_prefix="monitor")
            return self
        except BaseException:
            self.close()
            raise

    def __exit__(self, *exc):
        self.close()

    def close(self):
        self.closing = True
        if self.notify >= 0:
            os.close(self.notify)
            self.notify = -1
        if self.cursor:
            self.cursor.close()
            self.cursor = None
        # Zawieszony skaner nie może wstrzymać zamknięcia do końca limitu archiwum.
        self.stats["closed_unfinished"] = len(self.pending) + len(self.deferred) + self.unfinished
        for session in (*self.sessions, self.archive_session):
            if hasattr(session, "abort"):
                session.abort()
        if self.pool:
            self.pool.shutdown(wait=True, cancel_futures=True)
            self.pool = None
        # Wyniki gotowe przed zamknięciem (także wykrycia) muszą dotrzeć do raportu.
        while not self.results.empty():
            self.report(*self.results.get_nowait())
        for session in self.sessions:
            session.close()
        if self.archive_session is not None:
            self.archive_session.close()
        for attr in ("notify", "base"):
            fd = getattr(self, attr)
            if fd >= 0:
                os.close(fd)
                setattr(self, attr, -1)

    def sample_fds(self):
        n = len(os.listdir("/proc/self/fd")) - 1
        with self.lock:
            self.stats["peak_fds_sample"] = max(n, self.stats["peak_fds_sample"])
        if self.limit != resource.RLIM_INFINITY and n + 12 + 3 * (len(self.sessions)-1) > self.limit:
            raise OSError(errno.EMFILE, 'No backup of descriptors')

    @contextmanager
    def directory(self, parts, *, listing=True):
        if not parts and not listing:
            yield self.base
            return
        # Nie podążaj za symlinkiem także w pośrednim komponencie ścieżki.
        # dup dzieli pozycję katalogu. Po pierwszym scandir na Btrfs
        # ponowne przejście mogłoby zacząć się już na końcu katalogu.
        fd = self.base if self.grouped and parts else os.open(".", DIR, dir_fd=self.base)
        try:
            for name in parts:
                if name in (b"", b".", b"..") or b"/" in name:
                    raise ValueError('Incorrect component')
                child = os.open(name, DIR, dir_fd=fd)
                if fd != self.base:
                    os.close(fd)
                fd = child
                if os.fstat(fd).st_dev != self.device:
                    raise OSError(errno.EXDEV, 'Other device')
            yield fd
        finally:
            if fd != self.base:
                os.close(fd)

    def reset_watches(self, rescan=False):
        if not os.path.samestat(os.fstat(self.base), os.stat(self.root, follow_symlinks=False)):
            raise RuntimeError('The main directory of the experiment has been changed')
        if self.cursor:
            self.cursor.close()
            self.cursor = None
        self.todo.clear()
        if self.notify >= 0:
            os.close(self.notify)
            self.notify = -1
        self.notify = checked(LIBC.inotify_init1(os.O_CLOEXEC | os.O_NONBLOCK))
        self.watches = {}
        # Jedna bieżąca przyczyna na katalog. Ścieżki pozostają w pamięci procesu.
        self.gaps = OrderedDict()
        self.next_gap_check = time.monotonic() + 30
        self.by_path = {}
        self.children = {}
        self.walk((), rescan)

    @property
    def indexing(self):
        return bool(self.cursor or self.todo)

    def status(self):
        """Stan do odczytu w pętli odbierającej zdarzenia, bez odpytywania dysku."""
        oldest = min((entry[2] for entry in self.pending.values()), default=None)
        with self.lock:
            metrics = dict(self.stats)
            assigned = self.unfinished
            causes = list(self.open_unresolved.values())
        reasons = sorted(k[8:] for k in metrics if k.startswith("recheck_"))
        return dict(metrics, registered=len(self.watches) if self.notify >= 0 else 0,
                    # Stan bieżący: observing, watched_dirs, coverage, events_lost.
                    # Historia: incomplete_dirs, lost_reasons i liczniki recheck_*.
                    observing=self.notify >= 0, watched_dirs=len(self.watches),
                    coverage="registering" if self.indexing else "partial" if self.gaps else "complete",
                    coverage_gaps=len(self.gaps), **Counter(self.gaps.values()), events_lost=self.recheck, lost_reasons=reasons,
                    unresolved_scans=len(causes), limits_exceeded=causes.count("limits"),
                    unresolved_causes={c: causes.count(c) for c in CAUSES if c in causes},
                    archives=len(self.archives), archive_running=self.archive_path is not None,
                    indexing=self.indexing, pending=len(self.pending), assigned=assigned, deferred=len(self.deferred),
                    oldest_pending_ms=int((time.monotonic() - oldest) * 1000) if oldest else 0,
                    needs_recovery=self.recheck or bool(self.gaps))

    def register(self, fd, parts):
        if len(self.watches) >= self.max_dirs and parts not in self.by_path:
            raise RuntimeError('Folder Limit. Observation incomplete')
        mask = CLOSE_WRITE | MOVED_TO | CREATE | DELETE_SELF | MOVE_SELF
        wd = checked(LIBC.inotify_add_watch(self.notify, f'/proc/self/fd/{fd}'.encode(), mask))
        old = self.watches.get(wd)
        if old is not None and old != parts:
            self.retire(wd, removed=True)
        self.watches[wd] = parts
        self.by_path[parts] = wd
        if parts:
            self.children.setdefault(parts[:-1], set()).add(wd)
        self.stats["peak_watches"] = max(self.stats["peak_watches"], len(self.watches))

    def retire(self, wd, removed=False):
        # Usunięcie poddrzewa nie zleca ponownego skanowania całego /home.
        stack = [wd]
        while stack:
            item = stack.pop()
            parts = self.watches.pop(item, None)
            if parts is None:
                continue
            if self.by_path.get(parts) == item:
                del self.by_path[parts]
                stack.extend(self.children.pop(parts, ()))
                self.todo.pop(parts, None)
            if parts:
                self.children.get(parts[:-1], set()).discard(item)
            if not (removed and item == wd):
                if LIBC.inotify_rm_watch(self.notify, item) < 0 and ctypes.get_errno() != errno.EINVAL:
                    checked(-1)

    def excluded(self, path):
        if self.exclude and any(path[:i] in self.exclude for i in range(1, len(path) + 1)):
            with self.lock:
                self.stats["excluded"] += 1
            return True
        return False

    def walk(self, parts, rescan):
        if self.excluded(parts):
            return
        if len(self.todo) >= self.max_dirs and parts not in self.todo:
            raise RuntimeError('Limit of waiting directories. Observation incomplete')
        self.todo[parts] = rescan or self.todo.get(parts, False)

    def entries(self, parts, rescan):
        try:
            with self.directory(parts) as fd:
                self.register(fd, parts)
                with os.scandir(fd) as entries:
                    for entry in entries:
                        if parts not in self.by_path:
                            return
                        path = parts + (os.fsencode(entry.name),)
                        if entry.is_dir(follow_symlinks=False):
                            self.walk(path, rescan)
                        elif entry.is_file(follow_symlinks=False):
                            # Podczas rozruchu podkatalog mógł zmienić się przed rejestracją.
                            try:
                                if rescan or (self.incremental and
                                        entry.stat(follow_symlinks=False).st_ctime_ns >= self.started_ns):
                                    # Wstrzymuj wyłącznie dodawanie zadań. Ten sam wpis
                                    # pozostaje w generatorze aż zwolni się miejsce.
                                    while len(self.pending) >= self.tree_limit:
                                        yield True
                                        if parts not in self.by_path:
                                            return
                                    self.enqueue(path, "tree" if rescan else "boot")
                            except FileNotFoundError:
                                with self.lock:
                                    self.stats["gone"] += 1
                        yield
            self.gaps.pop(parts, None)
        except FileNotFoundError:
            self.gaps.pop(parts, None)
            with self.lock:
                self.stats["gone"] += 1
        except OSError as exc:
            if exc.errno not in GAP_KEYS:
                raise
            reason = GAP_KEYS[exc.errno]
            if self.gaps.get(parts) != reason:
                self.gaps[parts] = reason
                self.failed(parts, exc, directory=True)

    def retry_gaps(self):
        # Po zmianie uprawnień nie musi przyjść zdarzenie inotify.
        # Ponawiaj małymi partiami, bez pełnego skanu katalogu głównego.
        now = time.monotonic()
        if now < self.next_gap_check:
            return
        self.next_gap_check = now + 30
        for _ in range(min(len(self.gaps), 16, self.max_dirs - len(self.todo))):
            parts = next(iter(self.gaps))
            self.gaps.move_to_end(parts)
            self.walk(parts, rescan=bool(parts))

    @property
    def tree_limit(self):
        if self.paced:
            return min(1024, max(1, self.capacity // 8))
        return max(1, self.capacity * 3 // 4)

    def can_accelerate(self, now):
        """Skracaj przerwy tylko poza seriami zapisów i przy zapasie CPU."""
        return (not self.eco.busy and not self.urgent and len(self.pending) < self.tree_limit
                and (not self.eco.burst_until or now >= self.eco.burst_until + .5))

    def advance_tree(self):
        # Nie czekaj na skanowanie dużego drzewa w jednej iteracji.
        started = time.monotonic()
        if self.paced and started < self.tree_next:
            return
        deadline = started + (.002 if self.paced else .005)
        for _ in range(256):
            if self.cursor is None:
                if not self.todo:
                    break
                self.cursor = self.entries(*self.todo.popitem(last=False))
            state = next(self.cursor, False)
            if state is False:
                self.cursor = None
            elif state is True:
                self.stats["tree_paused"] += 1
                break
            if time.monotonic() >= deadline:
                break

        if self.paced:
            now = time.monotonic()
            factor = .5 if self.can_accelerate(now) else 3
            self.tree_next = now + min(.006, factor * (now - started))

    def event(self, wd, mask, name):
        self.stats["inotify_records"] += 1
        if mask & OVERFLOW:
            self.stats["kernel_overflows"] += 1
            self.lost("kernel_overflow")
            return
        if wd not in self.watches:
            return
        if mask & (IGNORED | MOVE_SELF | DELETE_SELF):
            if not self.watches[wd]:
                self.lost("root_lost")
            else:
                self.retire(wd, removed=bool(mask & IGNORED))
            return
        if not name or name in (b".", b"..") or b"/" in name:
            raise ValueError('Invalid event name')
        path = self.watches[wd] + (name,)
        if mask & ISDIR:
            if mask & (CREATE | MOVED_TO):
                self.stats["new_dirs"] += 1
                self.stats["dirs_moved" if mask & MOVED_TO else "dirs_created"] += 1
                self.walk(path, True)
            return
        if not mask & (CLOSE_WRITE | MOVED_TO):
            return
        self.stats["events"] += 1
        self.enqueue(path, "event")

    def lost(self, reason):
        # Powód utraty zdarzeń zostaje w statystykach, a nie tylko flaga.
        self.recheck = True
        self.stats["recheck_" + reason] += 1

    def event_stat(self, path):
        parts, name = path[:-1], path[-1]
        if self._batch is not None:
            fd = self._parents.get(parts)
            if fd is None and len(self._parents) < 2:
                fd = self._batch.enter_context(self.directory(parts, listing=False))
                self._parents[parts] = fd
            if fd is not None:
                return os.stat(name, dir_fd=fd, follow_symlinks=False)
        with self.directory(parts, listing=False) as fd:
            return os.stat(name, dir_fd=fd, follow_symlinks=False)

    def enqueue(self, path, source="event"):
        # Liczniki źródeł bez nazw plików: event, tree (nowe drzewo), boot (rozruch).
        if self.excluded(path):
            return
        with self.lock:
            self.stats["enq_" + source] += 1
        name = path[-1]
        if len(self.pending) >= self.capacity and path not in self.pending:
            self.lost("queue_full")
            self.stats["queue_overflows"] += 1
            return
        try:
            info = self.event_stat(path)
        except FileNotFoundError:
            with self.lock:
                self.stats["gone"] += 1
            return
        except OSError as exc:
            self.failed(path, exc)
            return
        current = version(info)
        now = time.monotonic()
        if (self.cooldown and path not in self.pending and info.st_size >= COOLDOWN_BYTES
                and not executable(name, info.st_mode) and not name.lower().endswith(ARCHIVES)):
            with self.lock:
                started, *same = self.big_started.get(path, (None,))
            if started is not None and same == [info.st_dev, info.st_ino] and now < started + self.cooldown:
                self.deferred.setdefault(path, started + self.cooldown)
                with self.lock:
                    self.stats["deferred_big"] += 1
                return
        if path in self.pending:
            with self.lock:
                self.stats["merged" if self.pending[path][0] == current else "superseded"] += 1
        # copy2 ustawia czasy i uprawnienia dopiero po zamknięciu pliku.
        # Opóźnienie dotyczy partii, a nie każdego pliku osobno.
        if self.eco:
            if source == "event":
                self.eco.record(now)
            self.urgent.pop(path, None)
            self.archives.pop(path, None)
            self.regular.pop(path, None)
            if expensive(path, current) or source == "timeout":
                self.archives[path] = None
            else:
                self.regular[path] = None
                if executable(name, info.st_mode):
                    self.urgent[path] = None
        if path in self.pending or path in self.inflight:
            self.stats["repeat_" + source] += 1
        if path not in self.pending:
            self.stats["accepted_" + source] += 1
        first = self.pending[path][2] if path in self.pending else now
        self.pending[path] = current, now + .015, first
        if not self.compact:
            self.pending.move_to_end(path)
        self.stats["peak_pending"] = max(len(self.pending), self.stats["peak_pending"])

    def retry_due(self):
        # Tylko pętla zdarzeń modyfikuje kolejki. Nie wstrzymuj jej na czas oczekiwania.
        now = time.monotonic()
        if now < self.next_retry_check or len(self.pending) >= self.capacity:
            return
        self.next_retry_check = now + 1
        with self.lock:
            for path, (current, count, due) in self.timeout_jobs.items():
                if due <= now and path not in self.pending and path not in self.inflight:
                    self.timeout_jobs[path] = current, count + 1, float("inf")
                    break
            else:
                return
        self.enqueue(path, "timeout")

    def unresolved_details(self):
        with self.lock:
            return [(os.fsdecode(b"/".join(path)), reason, self.timeout_jobs[path][1]
                     if path in self.timeout_jobs else 0)
                    for path, reason in self.open_unresolved.items()]

    def resolved(self, path):
        # Wywoływane pod self.lock.
        self.open_unresolved.pop(path, None)
        self.timeout_jobs.pop(path, None)

    def failed(self, path, exc, directory=False, *, timed_out=None):
        with self.lock:
            self.stats["unresolved"] += 1
            self.stats["incomplete_dirs" if directory else "cause_" + cause(exc)] += 1
            if not directory:
                self.open_unresolved[path] = cause(exc)
                if timed_out is None:
                    self.timeout_jobs.pop(path, None)
                else:
                    current, count = timed_out
                    due = (time.monotonic() + TIMEOUT_RETRIES[count][0]
                           if count < len(TIMEOUT_RETRIES) else float("inf"))
                    self.timeout_jobs[path] = current, count, due
            if exc.errno == errno.EFBIG:
                self.stats["limits_exceeded"] += 1
            self.stats[f"errno_{exc.errno or type(exc).__name__}"] += 1
        self.emit(path, "unresolved", str(exc))

    def prune(self):
        """Usuń z licznika bez werdyktu pliki skasowane lub przeniesione: inotify nie zgłasza ich zniknięcia."""
        with self.lock:
            paths = list(self.open_unresolved)
        for path in paths:
            try:
                os.stat(b"/".join(path), dir_fd=self.base, follow_symlinks=False)
            except (FileNotFoundError, NotADirectoryError):
                with self.lock:
                    self.resolved(path)
            except OSError:
                pass  # np. brak dostępu: plik istnieje, wpis zostaje

    def emit(self, path, status, detail, *extra):
        result = (os.fsdecode(b"/".join(path)), status, detail, *extra)
        if self.pool:
            self.results.put(result)
        else:
            self.report(*result)

    def changed_found(self, path, earlier):
        """Wykrycie w wersji, której już nie ma. Wersja ze skanu: kwarantanna odmówi przeniesienia."""
        verdict, current, review = earlier
        with self.lock:
            # Wyciszone (pamięć alarmów) nie barwią nagłówka; kwarantanna i tak dostaje wynik.
            self.stats["muted" if review and review[0][1] else "found"] += 1
            self.stats["found_changed"] += 1
        if self.versions:
            review = (review[0] if review else ("", False), current)
        self.emit(path, "found", verdict + ' (file changed after scan)', *review)

    def scan(self, path, expected, session=None):
        archive = self.eco and expected and expensive(path, expected)
        began = time.monotonic()
        for attempt in range(2):
            if self.closing:
                return
            scanning = False
            try:
                with self.directory(path[:-1], listing=False) as parent:
                    name = path[-1]
                    st = os.stat(name, dir_fd=parent, follow_symlinks=False)
                    if not stat.S_ISREG(st.st_mode):
                        with self.lock:
                            self.stats["nonregular"] += 1
                        return
                    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
                    try:
                        info = os.fstat(fd)
                        current = version(info)
                        if not stat.S_ISREG(info.st_mode) or info.st_dev != self.device:
                            raise OSError(errno.EXDEV, 'Unsupported File')
                        if info.st_size > self.max_bytes:
                            raise OSError(errno.EFBIG, 'File exceeds limit')
                        with self.lock:
                            if expected and expected != current:
                                self.stats["superseded"] += 1
                            sample = self.stats["attempts"] % 128 == 0
                        if sample:
                            self.sample_fds()
                        with self.lock:
                            self.stats["attempts"] += 1
                            job = self.timeout_jobs.get(path)
                            retries = job[1] if job and job[0] == current else 0
                        scanning = True
                        engine = session or self.session
                        if archive and self.archive_session is not None:
                            engine = self.archive_session
                        if retries and isinstance(engine, Session):
                            _, normal, large = TIMEOUT_RETRIES[retries - 1]
                            verdict = engine.scan(fd, reply_timeout=large if archive else normal)
                        elif archive and isinstance(engine, Session):
                            verdict = engine.scan(fd, reply_timeout=ARCHIVE_TIMEOUT)
                        else:
                            verdict = engine.scan(fd)
                        if limit_exceeded(verdict):
                            raise OSError(errno.EFBIG, 'Oversized Clamd Analysis Limit')
                        if sample:
                            self.sample_fds()
                        scanning = False
                        review = ()
                        if verdict and self.review and version(os.fstat(fd)) == current:
                            review = (self.review(path, fd, verdict),)
                        try:
                            changed = version(os.fstat(fd)) != current or version(os.stat(
                                name, dir_fd=parent, follow_symlinks=False)) != current
                        except FileNotFoundError:
                            if not verdict:
                                raise
                            changed = True  # usunięty po wykryciu: alarm i tak się należy
                        if changed:
                            with self.lock:
                                self.stats["changed"] += 1
                            if verdict:
                                # Alarm od razu, niezależnie od dalszych prób. Druga próba sprawdza
                                # bieżącą wersję: po chmod lub touch nie będzie kolejnego zdarzenia zapisu.
                                self.changed_found(path, (verdict, current, review))
                                if attempt:
                                    return
                            raise OSError(errno.ESTALE, 'Change during analysis')
                    finally:
                        os.close(fd)
            except FileNotFoundError as exc:
                if not scanning:
                    with self.lock:
                        self.stats["gone"] += 1
                        self.resolved(path)
                else:
                    self.failed(path, exc)
                return
            except OSError as exc:
                transient = isinstance(exc, (ConnectionError, TimeoutError)) or exc.errno in (
                    errno.ESTALE, errno.EAGAIN, errno.ENOBUFS)
                if self.retry_timeouts and scanning and cause(exc) == "timeout":
                    if archive:
                        with self.lock:
                            self.stats["archive_timeouts"] += 1
                    self.failed(path, exc, timed_out=(current, retries))
                    return
                if archive and isinstance(exc, TimeoutError):
                    # clamd może nadal analizować pierwszy deskryptor.
                    with self.lock:
                        self.stats["archive_timeouts"] += 1
                    self.failed(path, exc)
                    return
                if not attempt and transient and not self.closing:
                    with self.lock:
                        self.stats["retries"] += 1
                    time.sleep(.02)
                    continue
                self.failed(path, exc)
                return
            status = "found" if verdict else "clean"
            with self.lock:
                # Odstęp liczy się od werdyktu dla niezmienionej wersji; błąd skanu go nie uruchamia.
                if self.cooldown and current[2] >= COOLDOWN_BYTES:
                    self.big_started[path] = began, current[0], current[1]
                self.stats["muted" if verdict and review and review[0][1] else status] += 1
                self.resolved(path)
            if self.versions:
                review = (review[0] if review else ("", False), current)
            self.emit(path, status, verdict, *review)
            return

    def run_batch(self, session, tasks):
        for path, (expected, _, first) in tasks:
            if self.closing:
                return
            age = int(1000 * (time.monotonic() - first))
            with self.lock:
                self.stats["max_wait_ms"] = max(self.stats["max_wait_ms"], age)
            start = time.monotonic()
            self.scan(path, expected, session)
            with self.lock:
                if not self.closing:
                    self.unfinished -= 1
                elapsed = time.monotonic() - start
                if self.eco and expensive(path, expected):
                    self.stats["archive_jobs"] += 1
                    self.stats["max_archive_ms"] = max(self.stats["max_archive_ms"], int(elapsed * 1000))
                else:
                    self.latency = .875 * self.latency + .125 * elapsed

    def collect(self, timeout=0):
        if self.running:
            if self.grouped and not timeout:
                done = [future for future in self.running if future.done()]
            else:
                done, _ = wait(self.running, timeout=timeout, return_when=FIRST_COMPLETED)
            for future in done:
                session, paths = self.running.pop(future)
                self.available.append(session)
                self.inflight.difference_update(paths)
                if self.archive_path in paths:
                    self.archive_path = None
                future.result()
        while not self.results.empty():
            self.report(*self.results.get_nowait())

    def release_deferred(self):
        now = time.monotonic()
        for path in [p for p, due in self.deferred.items() if due <= now]:
            del self.deferred[path]
            self.enqueue(path, "deferred")
        with self.lock:  # scan() zapisuje big_started w wątkach roboczych
            for path in [p for p, t in self.big_started.items() if now >= t[0] + self.cooldown and p not in self.deferred]:
                del self.big_started[path]

    def take(self, now):
        # Co czwarte zadanie pochodzi z początku wspólnej kolejki.
        queue = self.regular if self.eco else self.pending
        if not queue:
            return None
        path = next(iter(queue))
        if self.urgent and self.streak < 3:
            candidate = next(iter(self.urgent))
            if self.pending[candidate][1] <= now and candidate not in self.inflight:
                path = candidate
        if self.pending[path][1] > now:
            return None
        if path in self.inflight:
            queue.move_to_end(path)
            if path in self.urgent:
                self.urgent.move_to_end(path)
            return None
        if path in self.urgent:
            del self.urgent[path]
            self.streak = (self.streak + 1) % 4
            self.stats["priority"] += 1
        else:
            self.streak = 0
        self.regular.pop(path, None)
        return path, self.pending.pop(path)

    def hold_background(self, now, queue, archive=False):
        """Krótka przerwa podczas rozpakowywania. Nie blokuje przyjęcia nowych zdarzeń."""
        if not self.quiet or not queue or len(self.pending) * 4 >= self.capacity * 3:
            return False
        first = self.pending[next(iter(queue))][2]
        if self.paced and not self.urgent and now < self.eco.burst_until + 2.2:
            # Nie dokładaj kosztu dużej partii w trakcie startu aplikacji.
            return now < min(first + 3, self.eco.burst_until + 2.2)
        if archive:
            # Daj programowi czas na rozpoczęcie odczytu i zapisu zawartości ZIP.
            if self.compact or self.archive_budget is not None:
                return now < min(first + 3, max(first + .6, self.eco.burst_until + .8))
            return now < min(first + 3, max(first + .45, self.eco.burst_until))
        if self.compact and not self.urgent:
            return now < min(first + 1.5, self.eco.burst_until + .45)
        return not self.urgent and now < min(first + 1, self.eco.burst_until)

    def dispatch(self, batch):
        self.collect()
        count = len(self.pending)
        # Przy zwykłej pracy używamy jednej sesji. Zaległości odblokowują kolejne.
        limit = min(len(self.sessions), 1 if count < 32 else 2 if count < 256 else 4)
        now = time.monotonic()
        if self.eco:
            if self.archive_budget is not None:
                if self.urgent:
                    self.urgent_until = now + .15
                self.archive_budget.update(now, self.archive_path is not None,
                                           self.eco.burst_until, now < self.urgent_until)
            limit = min(limit, self.eco.limit(now))
            if count >= 32 and limit == 1:
                self.stats["limited_steps"] += 1
        # Tylko jedno kosztowne zadanie. Pozostałe sesje mogą odbierać pilne pliki.
        if self.archive_path is not None and (self.urgent or count < 32):
            limit = min(2, len(self.sessions))
        while self.pending and len(self.running) < limit and batch:
            tasks = []
            archive = next(iter(self.archives), None)
            if (archive is not None and self.archive_path is None and archive not in self.inflight
                    and self.pending[archive][1] <= now and (not self.urgent or limit > 1)
                    and not self.hold_background(now, self.archives, archive=True)):
                self.archive_path = archive
                del self.archives[archive]
                tasks.append((archive, self.pending.pop(archive)))
                if self.urgent or count < 32:
                    limit = min(2, len(self.sessions))
            else:
                if self.hold_background(now, self.regular):
                    self.stats["deferred_steps"] += 1
                    break
                size = 2 if self.eco else 8
                if self.grouped and not self.urgent and self.latency < .001 and count >= 64:
                    size = 12
                for _ in range(min(size, batch, len(self.pending))):
                    task = self.take(now)
                    if task is None:
                        break
                    tasks.append(task)
            if not tasks:
                break
            session = self.available.pop()
            paths = [path for path, _ in tasks]
            self.inflight.update(paths)
            with self.lock:
                self.unfinished += len(tasks)
            future = self.pool.submit(self.run_batch, session, tasks)
            self.running[future] = session, paths
            batch -= len(tasks)
            self.stats["peak_parallel"] = max(self.stats["peak_parallel"], len(self.running))

    def read_events(self, data):
        offset = 0
        while offset < len(data):
            wd, mask, _, size = EVENT.unpack_from(data, offset)
            offset += EVENT.size
            if self._batch is not None and mask & (ISDIR | IGNORED | MOVE_SELF | DELETE_SELF | OVERFLOW):
                self._parents.clear()
                self._batch.close()
            self.event(wd, mask, data[offset:offset+size].split(b"\0", 1)[0])
            offset += size

    def step(self, batch=128):
        """Jedna porcja zdarzeń i pracy. False oznacza pustą kolejkę w chwili odczytu."""
        if batch < 1:
            raise ValueError('Invalid batch')
        try:
            data = os.read(self.notify, 65536)
        except BlockingIOError:
            data = b""
        if data and self.grouped:
            # Deskryptory służą tylko do stat w bieżącym odczycie inotify.
            # Skan zawsze otwiera ścieżkę od nowa i sprawdza wersję.
            with ExitStack() as stack:
                self._batch = stack
                try:
                    self.read_events(data)
                finally:
                    self._parents.clear()
                    self._batch = None
        elif data:
            self.read_events(data)
        if data and self.eco and time.monotonic() < self.eco.burst_until:
            # Odbieraj grupę zdarzeń zamiast budzić proces dla każdego pliku.
            pause = .025 if self.compact and len(self.pending) < self.capacity // 2 else .010
            time.sleep(pause if self.quiet and not self.urgent else .005)
        if self.recheck:
            if not self.automatic_rescan:
                reasons = sorted(k[8:] for k in self.stats if k.startswith("recheck_"))
                raise RuntimeError('Loss of events (%s). A separate supplementary scan is required.' % ", ".join(reasons))
            if self.running:
                self.collect(.005)
                return True
            self.recheck = False
            self.stats["reconciliations"] += 1
            self.pending.clear()
            self.urgent.clear()
            self.archives.clear()
            self.regular.clear()
            self.reset_watches(rescan=True)
            return True
        if self.retry_timeouts:
            self.retry_due()
        if self.deferred or self.big_started:
            self.release_deferred()
        if self.gaps:
            self.retry_gaps()
        if self.indexing:
            self.advance_tree()
        backlog = len(self.pending) >= 32 and (self.eco or self.latency >= .002)
        if self.pool and (self.eco or self.running or backlog):
            self.dispatch(batch)
            if not data:
                if self.running:
                    self.collect(.005)
                elif self.indexing and not self.pending and self.paced:
                    delay = self.tree_next - time.monotonic()
                    if delay > 0:
                        select.select([self.notify], [], [], delay)
                elif self.pending:
                    time.sleep(.008 if self.quiet and not self.urgent else .002)
            return bool(data or self.pending or self.running or self.indexing)
        work = min(batch, len(self.pending))
        # Wolny odbiorca nie może zatrzymać odczytu zdarzeń na całą partię.
        until = time.monotonic() + .025
        for index in range(work):
            if index and (time.monotonic() >= until or (self.pool and self.latency >= .002)):
                break
            _, ready, _ = next(iter(self.pending.values()))
            delay = ready - time.monotonic()
            if delay > 0:
                if not data:
                    time.sleep(min(delay, .005))
                break
            task = self.take(time.monotonic())
            if task is None:
                break
            with self.lock:
                self.unfinished += 1
            self.run_batch(self.session, [task])
        if self.pool:
            self.collect()
        return bool(data or work or self.indexing)
