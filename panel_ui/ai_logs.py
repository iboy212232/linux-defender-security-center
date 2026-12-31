"""Porównanie cytatów z ręcznie zweryfikowanymi dziennikami. Bez zmiany reguł ClamAV."""
import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import re
import stat
from uuid import UUID


def snapshot(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= 16 * 1024**2:
            return None
        data = stream.read(before.st_size + 1)
        after = os.stat(path, follow_symlinks=False)
        if (len(data) != before.st_size or not os.path.samestat(before, after)
                or before.st_ctime_ns != after.st_ctime_ns):
            return None
    return data, after.st_ctime_ns


def quote_keys(record):
    # Skrót otoczenia cytatu, bez przechowywania treści rozmów w bazie.
    for match in re.finditer(rb"\.wsf", record, re.I):
        yield hashlib.sha256(record[max(0, match.start()-112):match.end()+64]).digest()


def reference_keys(rows):
    from experimental.detections import SIGNATURE
    keys = set()
    for line, expected in rows:
        path, _, signature = line.rpartition(": ")
        if signature != SIGNATURE:
            continue
        try:
            sample = snapshot(path)
        except OSError:
            continue
        if not sample:
            continue
        prefix = hashlib.sha256()
        candidates = set()
        for record in BytesIO(sample[0]):
            prefix.update(record)
            candidates.update(quote_keys(record))
            if prefix.hexdigest() == expected:
                keys.update(candidates)
                break
    return keys


def other_records(path, data, known):
    """Oddziel całe rekordy ze znanymi cytatami. Oryginał zawsze przechodzi pełny skan."""
    from experimental.detections import CHAT, CLAUDE, EXTENSIONS, SESSION
    path = Path(path)
    if path.resolve() != path or not data.endswith(b"\n"):
        return None
    codex = path.is_relative_to(SESSION)
    if not codex and not path.is_relative_to(CLAUDE):
        return None
    session = path.stem[-36:] if codex else path.stem
    if str(UUID(session)) != session:
        return None
    remainder = bytearray()
    quoted = conversation = False
    for index, record in enumerate(BytesIO(data)):
        if len(record) > 1024**2:
            return None
        row = json.loads(record.decode("utf-8"))
        if not isinstance(row, dict) or not isinstance(row.get("type"), str):
            return None
        kind = row["type"]
        if codex:
            payload = row.get("payload")
            if not isinstance(payload, dict):
                return None
            if index == 0 and kind != "session_meta":
                return None
            if kind == "session_meta" and payload.get("id") != session:
                return None
            conversation |= (kind == "response_item" and payload.get("type") == "message"
                             and payload.get("role") in ("user", "assistant"))
        else:
            if row.get("sessionId", session) != session:
                return None
            if kind in ("user", "assistant"):
                message = row.get("message")
                if row.get("sessionId") != session or not isinstance(message, dict) or message.get("role") != kind:
                    return None
                conversation = True
        keys = set(quote_keys(record))
        if not keys:
            remainder.extend(record)
            continue
        if kind not in CHAT:
            return None
        # Dopuszczamy też dosłowną, stałą listę rozszerzeń z dokumentacji projektu.
        if not keys <= known and (EXTENSIONS not in record or
                                   record.lower().count(b".wsf") != record.count(EXTENSIONS)):
            return None
        quoted = True
    return bytes(remainder) if quoted and conversation and remainder else None
