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
        raise PermissionError("Katalog kwarantanny musi być prywatny")
    return store


def parent_fd(root, parts):
    """Katalog nadrzędny bez podążania za symlinkami w żadnym komponencie pod root."""
    fd = os.open(root, DIR)
    try:
        for name in parts:
            if name in (b"", b".", b"..") or b"/" in name:
                raise ValueError("Błędny komponent")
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
        where = os.fsencode(os.readlink(f"/proc/self/fd/{parent}"))
        home = os.fsencode(str(store.resolve()))
        if where == home or where.startswith(home + b"/"):
            raise OSError(1, "Plik jest już w kwarantannie")
        info = os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)
        if not stat.S_ISREG(info.st_mode):
            raise OSError(0, "To nie jest zwykły plik")
        if info.st_nlink != 1:
            # Druga nazwa zostałaby na miejscu, a fchmod zmieniłby jej prawa.
            raise OSError(errno.EMLINK, "Plik ma inne dowiązania twarde, pozostaje na miejscu")
        if seen is not None and version(info) != tuple(seen):
            raise OSError(errno.ESTALE, "Plik zmienił się po skanie, pozostaje na miejscu")
        if info.st_dev != store.stat().st_dev:
            # Kopia i usunięcie mogłyby zostawić dwie albo zero kopii. Bez wyjątków.
            raise OSError(18, "Inny system plików, plik pozostaje na miejscu")
        entry_id = f"{time.time_ns()}-{secrets.token_hex(4)}"
        entry = store / entry_id
        entry.mkdir(mode=0o700)
        try:
            meta = dict(path=os.fsdecode(os.path.join(os.fsencode(root), *parts)),
                        signature=signature, time=time.time(), size=info.st_size,
                        mode=stat.S_IMODE(info.st_mode))
            (entry / "meta.json").write_text(json.dumps(meta))
            os.rename(parts[-1], entry / "plik", src_dir_fd=parent)
        except BaseException:
            shutil.rmtree(entry, ignore_errors=True)
            raise
        moved = os.stat(entry / "plik", follow_symlinks=False)
        # rename zmienia ctime, więc po przeniesieniu porównujemy dev, ino, rozmiar i mtime.
        if version(moved)[:4] != version(info)[:4] or not stat.S_ISREG(moved.st_mode) or moved.st_nlink != 1:
            # Podmiana lub zapis między sprawdzeniem a przeniesieniem: odłóż obiekt bez nadpisywania.
            try:
                os.link(entry / "plik", parts[-1], dst_dir_fd=parent, follow_symlinks=False)
            except OSError:
                meta["unverified"] = True
                (entry / "meta.json").write_text(json.dumps(meta))
                raise OSError(errno.EEXIST, "Plik zmienił się podczas przenoszenia, a jego miejsce jest zajęte. "
                                            "Pozostaje w kwarantannie z dawnymi prawami") from None
            shutil.rmtree(entry)
            raise OSError(errno.EBUSY, "Plik zmienił się przed przeniesieniem, pozostaje na miejscu")
        # Po przeniesieniu: tylko odczyt, bez prawa wykonania.
        fd = os.open(entry / "plik", os.O_RDONLY | os.O_NOFOLLOW)
        try:
            if (os.fstat(fd).st_dev, os.fstat(fd).st_ino) != (moved.st_dev, moved.st_ino):
                raise OSError(errno.EBUSY, "Obiekt w magazynie zmienił się, prawa bez zmian")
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
        raise ValueError("Błędny identyfikator")
    return private(store) / entry_id


def restore(entry_id, store=STORE):
    """Na dawne miejsce. Istniejący plik ani symlink w katalogu docelowym nie zostanie nadpisany."""
    entry = entry_dir(entry_id, store)
    meta = json.loads((entry / "meta.json").read_text())
    target = os.fsencode(meta["path"])
    head, name = os.path.split(target)
    if not head.startswith(b"/") or not name:
        raise ValueError("Błędna ścieżka w metadanych")
    # Żaden komponent ścieżki docelowej nie może być symlinkiem.
    parent = parent_fd(b"/", [part for part in head.split(b"/") if part])
    try:
        # link nie nadpisuje: FileExistsError, gdy w tym czasie coś powstało.
        os.link(entry / "plik", name, dst_dir_fd=parent, follow_symlinks=False)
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
