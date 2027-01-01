"""Etap 8: kwarantanna użytkownika dla nowego monitora. Bez roota i bez kopiowania.

Plik jest przenoszony przez rename w obrębie jednego systemu plików, dostaje tryb 0400
i trafia do prywatnego katalogu. Przywrócenie nigdy nie nadpisuje istniejącego pliku.
"""
import errno
import json
import os
from pathlib import Path
import secrets
import shutil
import stat
import time

from .monitor import DIR, version

STORE = Path.home() / ".local/share/clamav-panel/kwarantanna"


def private(store):
    store = Path(store)
    store.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = store.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise PermissionError('The quarantine catalogue must be private.')
    return store


def parent_fd(root, parts):
    """Katalog nadrzędny bez podążania za symlinkami w żadnym komponencie pod root."""
    fd = os.open(root, DIR)
    try:
        for name in parts:
            if name in (b"", b".", b"..") or b"/" in name:
                raise ValueError('Incorrect component')
            child = os.open(name, DIR, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def isolate(root, parts, signature, store=STORE, seen=None):
    """Przenieś root/parts do kwarantanny. Zwraca identyfikator wpisu.

    seen: monitor.version() obiektu ze skanu. Inna wersja tuż przed przeniesieniem oznacza
    nieprzeskanowaną treść: plik zostaje na miejscu.
    """
    store = private(store)
    parts = tuple(parts)
    parent = parent_fd(root, parts[:-1])
    try:
        # Plik w magazynie nie wraca do kwarantanny: bez tego monitor przenosiłby go w kółko.
        where = os.fsencode(os.readlink(f'/proc/self/fd/{parent}'))
        home = os.fsencode(str(store.resolve()))
        if where == home or where.startswith(home + b"/"):
            raise OSError(1, 'The file is already in quarantine.')
        info = os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)
        if not stat.S_ISREG(info.st_mode):
            raise OSError(0, 'This is not an ordinary file.')
        if info.st_nlink != 1:
            # Druga nazwa zostałaby na miejscu, a fchmod zmieniłby jej prawa.
            raise OSError(errno.EMLINK, 'The file has other hard links, remains in place')
        if seen is not None and version(info) != tuple(seen):
            raise OSError(errno.ESTALE, 'The file changed after the scan, stays in place')
        if info.st_dev != store.stat().st_dev:
            # Kopia i usunięcie mogłyby zostawić dwie albo zero kopii. Bez wyjątków.
            raise OSError(18, 'Another filesystem, the file remains in place')
        entry_id = f"{time.time_ns()}-{secrets.token_hex(4)}"
        entry = store / entry_id
        entry.mkdir(mode=0o700)
        try:
            meta = dict(path=os.fsdecode(os.path.join(os.fsencode(root), *parts)),
                        signature=signature, time=time.time(), size=info.st_size,
                        mode=stat.S_IMODE(info.st_mode))
            (entry / "meta.json").write_text(json.dumps(meta))
            os.rename(parts[-1], entry / "file", src_dir_fd=parent)
        except BaseException:
            shutil.rmtree(entry, ignore_errors=True)
            raise
        moved = os.stat(entry / "file", follow_symlinks=False)
        # rename zmienia ctime, więc po przeniesieniu porównujemy dev, ino, rozmiar i mtime.
        if version(moved)[:4] != version(info)[:4] or not stat.S_ISREG(moved.st_mode) or moved.st_nlink != 1:
            # Podmiana lub zapis między sprawdzeniem a przeniesieniem: odłóż obiekt bez nadpisywania.
            try:
                os.link(entry / "file", parts[-1], dst_dir_fd=parent, follow_symlinks=False)
            except OSError:
                meta["unverified"] = True
                (entry / "meta.json").write_text(json.dumps(meta))
                raise OSError(errno.EEXIST, 'The file changed during the transfer, and its place is occupied. It remains quarantined with former rights.') from None
            shutil.rmtree(entry)
            raise OSError(errno.EBUSY, 'File changed before moving, remains in place')
        # Po przeniesieniu: tylko odczyt, bez prawa wykonania.
        fd = os.open(entry / "file", os.O_RDONLY | os.O_NOFOLLOW)
        try:
            if (os.fstat(fd).st_dev, os.fstat(fd).st_ino) != (moved.st_dev, moved.st_ino):
                raise OSError(errno.EBUSY, 'The object in the warehouse has changed, the rights unchanged')
            os.fchmod(fd, 0o400)
        finally:
            os.close(fd)
        return entry_id
    finally:
        os.close(parent)


def entries(store=STORE):
    store = Path(store)
    if not store.is_dir():
        return []
    rows = []
    for entry in sorted(store.iterdir()):
        try:
            rows.append(dict(json.loads((entry / "meta.json").read_text()), id=entry.name))
        except (OSError, ValueError):
            continue
    return rows


def entry_dir(entry_id, store):
    if not entry_id or "/" in entry_id or entry_id in (".", ".."):
        raise ValueError('Invalid identifier')
    return private(store) / entry_id


def restore(entry_id, store=STORE):
    """Na dawne miejsce. Istniejący plik ani symlink w katalogu docelowym nie zostanie nadpisany."""
    entry = entry_dir(entry_id, store)
    meta = json.loads((entry / "meta.json").read_text())
    target = os.fsencode(meta["path"])
    head, name = os.path.split(target)
    if not head.startswith(b"/") or not name:
        raise ValueError('Error Path in Metadata')
    # Żaden komponent ścieżki docelowej nie może być symlinkiem.
    parent = parent_fd(b"/", [part for part in head.split(b"/") if part])
    try:
        # link nie nadpisuje: FileExistsError, gdy w tym czasie coś powstało.
        os.link(entry / "file", name, dst_dir_fd=parent, follow_symlinks=False)
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=parent)
        try:
            os.fchmod(fd, meta.get("mode", 0o600) & 0o7777)
        finally:
            os.close(fd)
    finally:
        os.close(parent)
    shutil.rmtree(entry)
    return meta["path"]


def delete(entry_id, store=STORE):
    shutil.rmtree(entry_dir(entry_id, store))
