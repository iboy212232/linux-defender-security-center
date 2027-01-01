"""Lokalna pamięć powiadomień. Nigdy nie zmienia werdyktu ani decyzji o kwarantannie."""
from contextlib import closing, contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import time

from . import ai_settings
from .monitor import version as identity
from .quarantine import private

# W katalogu roboczym już wyłączonym z obserwacji przez runner.
CACHE = Path.home() / ".cache/clamav-panel"
LIMIT = 4 * 1024**2
ERRORS = (OSError, sqlite3.Error, ValueError, RecursionError)
SESSION = Path.home() / ".codex/sessions"
CLAUDE = Path.home() / ".claude/projects"
SESSION_LIMIT = 16 * 1024**2
# Stały cytat z dokumentacji. Zmiany kolejki PRIORITY nie rozszerzają reguły.
# Napis rozdzielony przed "wsf", żeby samo źródło nie pasowało do sygnatury.
EXTENSIONS = (b".doc .xls .ppt .dotm .xltm .odt .ods .odp .rtf "
              b".bat .cmd .hta .msi .lnk ." b"wsf")
SIGNATURE = "Vbs.Downloader.Agent-1388720 FOUND"
# Każdy z 3 podpisów tej sygnatury to rozszerzenie dokumentu, a po nim (do 70 bajtów dalej) końcówka "wsf".
# Nie cytuj tu podpisów dosłownie: każdy dziennik rozmowy, który przeczyta ten plik, dostałby wykrycie.
TRIGGER = re.compile(rb"wsf", re.IGNORECASE)
# Wiersze z treścią rozmowy: Codex (event_msg, response_item) i Claude Code (pozostałe).
CHAT = {"event_msg", "response_item", "user", "assistant", "attachment", "system", "api-request-blob",
        "api-request", "data-flow-records", "call-started"}
CONTEXT = b"jsonl-v1:"
CONTEXT_NOTE = 'AI conversation log. After excluding extension names, ClamAV did not report a threat.'


@contextmanager
def database(directory):
    path = private(directory) / "alerts.sqlite3"
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise PermissionError('History file is not private')
    finally:
        os.close(fd)
    with closing(sqlite3.connect(path, timeout=0.025)) as db, db:
        db.execute("""CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT, fingerprint BLOB UNIQUE,
            name TEXT, signature TEXT, note TEXT, seen INTEGER,
            hits INTEGER DEFAULT 1, muted INTEGER DEFAULT 0)""")
        db.execute("""CREATE TABLE IF NOT EXISTS conversations (
            scope BLOB PRIMARY KEY, alert BLOB, checked INTEGER, digest BLOB)""")
        yield db


def review(directory, version, path, fd, signature, *, scan=None):
    try:
        return remember(directory, version, path, fd, signature, scan=scan)
    except ERRORS:
        return "", False


def blocks(fd, start, end):
    for offset in range(start, end, 65536):
        count = min(end - offset, 65536)
        block = os.pread(fd, count, offset)
        if len(block) != count:
            raise OSError('Incomplete reading')
        yield block


def session_file(path, signature, info):
    if signature != SIGNATURE or info.st_uid != os.getuid() or info.st_mode & 0o133 or not ai_settings.enabled():
        return False
    full = Path("/home") / os.fsdecode(b"/".join(path))
    if full.is_relative_to(SESSION):
        pattern, root = r"\d{4}/\d{2}/\d{2}/rollout-[0-9a-fT-]+\.jsonl", SESSION
    elif full.is_relative_to(CLAUDE):
        pattern, root = r"[^/]+/[0-9a-f-]{36}(/subagents/agent-[0-9a-f]+)?\.jsonl", CLAUDE
    else:
        return False
    return re.fullmatch(pattern, str(full.relative_to(root))) is not None


def check_records(fd, start, end, digest, scan):
    """Przy pierwszym wykryciu potwierdź przyczynę na kopii. Później sprawdzaj tylko dopisek."""
    copy = os.memfd_create("clamav-review")
    try:
        pending = b""
        matches = 0
        for block in blocks(fd, start, end):
            digest.update(block)
            lines = (pending + block).split(b"\n")
            pending = lines.pop()
            if len(pending) > 1024**2:
                return False
            for line in lines:
                if len(line) > 1024**2:
                    return False
                row = json.loads(line.decode("utf-8"))
                if not (isinstance(row, dict) and isinstance(row.get("type"), str)):
                    return False
                if TRIGGER.search(line):
                    # Wzmianka w rozmowie: wycinamy ją, resztę i tak sprawdza ponowny skan kopii.
                    if row["type"] not in CHAT:
                        return False
                    line, count = TRIGGER.subn(b"   ", line)
                    matches += count
                if os.write(copy, line + b"\n") != len(line) + 1:
                    raise OSError('Incomplete copy')
        if pending or (not start and not matches):
            return False
        os.lseek(copy, 0, os.SEEK_SET)
        return scan(copy) is None
    finally:
        os.close(copy)


def conversation(directory, fd, info, scope, scan):
    with database(directory) as db:
        prior = db.execute("""SELECT alert,checked,digest FROM conversations
            JOIN alerts ON alert=fingerprint WHERE scope=?""", (scope,)).fetchone()
    digest = hashlib.sha256()
    start = 0
    if prior:
        key, start, expected = prior
        if type(start) is not int or not 0 < start <= info.st_size:
            return None
        for part in blocks(fd, 0, start):
            digest.update(part)
        if digest.digest() != expected:
            return None
    if start < info.st_size:
        if not check_records(fd, start, info.st_size, digest, scan):
            return None
    if not prior:
        key = CONTEXT + hashlib.sha256(scope + digest.digest()).digest()
    return key, (scope, key, info.st_size, digest.digest())


def remember(directory, version, path, fd, signature, *, scan=None):
    """Tylko w pracowniku skanującym, po wykryciu. Brak pewnego klucza oznacza zwykły alarm."""
    info = os.fstat(fd)
    size = info.st_size
    name = os.fsdecode(path[-1])
    note = 'No muting above 4 MiB' if size > LIMIT else 'No data available for muting'
    key = context = None
    candidate = scan is not None and 0 < size <= SESSION_LIMIT and session_file(path, signature, info)
    if candidate or 0 < size <= LIMIT:
        generation = version()
        if generation:
            suffix = b"\0".join((b"", b"/".join(path), signature.encode(), generation))
            if candidate:
                scope = hashlib.sha256(f"{info.st_dev}/{info.st_ino}".encode() + suffix).digest()
                result = conversation(directory, fd, info, scope, scan)
                if version() != generation:
                    return "", False
                if result and ai_settings.enabled():
                    key, context = result
                    note = CONTEXT_NOTE
            if key is None and size <= LIMIT:
                digest = hashlib.sha256()
                for part in blocks(fd, 0, size):
                    digest.update(part)
                digest.update(suffix)
                key = digest.digest()
                note = 'JSONL Log. Check the contents of the detection.' if name.lower().endswith(".jsonl") else ""
    if identity(os.fstat(fd)) != identity(info):
        return "", False
    name = "".join(c if c.isprintable() else "?" for c in name)
    signature = signature[:256]
    with database(directory) as db:
        # Zweryfikowany dziennik rozmowy startuje wyciszony; późniejsza decyzja użytkownika zostaje.
        muted, = db.execute("""INSERT INTO alerts(fingerprint,name,signature,note,seen,muted)
            VALUES (?,?,?,?,?,?) ON CONFLICT(fingerprint) DO UPDATE SET hits=hits+1, seen=excluded.seen
            RETURNING muted""", (key, name, signature, note, int(time.time()), int(context is not None))).fetchone()
        db.execute("""DELETE FROM alerts WHERE id IN
            (SELECT id FROM alerts ORDER BY seen DESC,id DESC LIMIT -1 OFFSET 200)""")
        if context:
            db.execute("INSERT OR REPLACE INTO conversations VALUES (?,?,?,?)", context)
        db.execute("DELETE FROM conversations WHERE NOT EXISTS (SELECT 1 FROM alerts WHERE fingerprint=alert)")
    return note, muted == 1


def recent(directory):
    if not (directory / "alerts.sqlite3").exists():
        return []
    with database(directory) as db:
        return db.execute("""SELECT fingerprint,name,signature,note,seen,hits,muted
                             FROM alerts ORDER BY seen DESC,id DESC LIMIT 200""").fetchall()


def mark(directory, entry, muted):
    with database(directory) as db:
        db.execute("UPDATE alerts SET muted=? WHERE fingerprint=?", (muted, entry))
