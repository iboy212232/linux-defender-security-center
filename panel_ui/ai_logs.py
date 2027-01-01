"""Porównanie cytatów z ręcznie zweryfikowanymi dziennikami. Bez zmiany reguł ClamAV."""
from datetime import datetime
import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import re
import stat
from uuid import UUID


MAX_LOG = 24 * 1024**2
MAX_RECORD = 2 * 1024**2


def snapshot(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= MAX_LOG:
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


def unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("Powtórzony klucz w dzienniku AI")
    return fields


def valid_message(payload):
    if payload.get("role") not in ("user", "assistant", "developer", "system"):
        return False
    content = payload.get("content")
    if isinstance(content, str):
        return bool(content.strip())
    if not isinstance(content, list) or not content:
        return False
    for part in content:
        if not isinstance(part, dict):
            return False
        kind = part.get("type")
        if kind in ("input_text", "output_text", "text"):
            value = part.get("text")
        elif kind == "input_image":
            value = part.get("image_url")
        else:
            return False
        if not isinstance(value, str) or not value.strip():
            return False
    return True


def session_records(path, data):
    """Czytaj do końca, aby sprawdzić również obecność wiadomości rozmowy."""
    from experimental.detections import CLAUDE, SESSION
    path = Path(path)
    if path.resolve() != path or not data.endswith(b"\n"):
        raise ValueError("Nieprawidłowy dziennik AI")
    codex = path.is_relative_to(SESSION)
    if not codex and not path.is_relative_to(CLAUDE):
        raise ValueError("Nieprawidłowy dziennik AI")
    agent = None
    if not codex and path.parent.name == "subagents":
        match = re.fullmatch(r"agent-([0-9a-f]+)", path.stem)
        if not match or path.parent.parent.parent.parent != CLAUDE:
            raise ValueError("Nieprawidłowa ścieżka podagenta Claude")
        agent = match[1]
        session = path.parent.parent.name
    else:
        session = path.stem[-36:] if codex else path.stem
    if str(UUID(session)) != session:
        raise ValueError("Nieprawidłowy dziennik AI")
    conversation = False
    for index, record in enumerate(BytesIO(data)):
        if len(record) > MAX_RECORD:
            raise ValueError("Nieprawidłowy dziennik AI")
        row = json.loads(record.decode("utf-8"), object_pairs_hook=unique_fields)
        if not isinstance(row, dict) or not isinstance(row.get("type"), str):
            raise ValueError("Nieprawidłowy dziennik AI")
        if "timestamp" in row:
            stamp = row["timestamp"]
            if not isinstance(stamp, str) or not re.fullmatch(
                    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:[.][0-9]{1,9})?Z", stamp):
                raise ValueError("Nieprawidłowy format czasu UTC")
            datetime.strptime(stamp[:19], "%Y-%m-%dT%H:%M:%S")  # Sprawdź również kalendarz i zakres godzin.
        if "ordinal" in row and (type(row["ordinal"]) is not int or not 0 <= row["ordinal"] < 2**63):
            raise ValueError("Nieprawidłowy numer wpisu")
        kind = row["type"]
        if codex:
            payload = row.get("payload")
            if not isinstance(payload, dict):
                raise ValueError("Nieprawidłowy dziennik AI")
            if index == 0 and kind != "session_meta":
                raise ValueError("Nieprawidłowy dziennik AI")
            if kind == "session_meta":
                if index or payload.get("id") != session:
                    raise ValueError("Niezgodny identyfikator pliku Codex")
                parent = payload.get("session_id", session)
                if parent != session:
                    # W zapisach guardian nazwa pliku odpowiada id podagenta.
                    if (payload.get("source") != {"subagent": {"other": "guardian"}}
                            or not isinstance(parent, str) or str(UUID(parent)) != parent):
                        raise ValueError("Niezgodny identyfikator sesji Codex")
            # A guardian's session_id refers to the parent declared in its header.
            for part in (row, payload):
                if part.get("session_id", parent) != parent or part.get("sessionId", parent) != parent:
                    raise ValueError("Inconsistent Codex session ID")
            if kind == "response_item" and payload.get("type") == "message":
                if not valid_message(payload):
                    raise ValueError("Invalid Codex message")
                conversation |= payload["role"] in ("user", "assistant")
        else:
            if row.get("sessionId", session) != session:
                raise ValueError("Nieprawidłowy dziennik AI")
            if agent and row.get("agentId", agent) != agent:
                raise ValueError("Niezgodny identyfikator podagenta Claude")
            if kind in ("user", "assistant"):
                if agent and (row.get("agentId") != agent or row.get("isSidechain") is not True):
                    raise ValueError("Niepotwierdzona wiadomość podagenta Claude")
                message = row.get("message")
                if row.get("sessionId") != session or not isinstance(message, dict) or message.get("role") != kind:
                    raise ValueError("Nieprawidłowy dziennik AI")
                conversation = True
        yield record, row
    if not conversation:
        raise ValueError("Brak wiadomości w dzienniku AI")


def encode(obj):
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()


def message_fingerprints(path, data, expected=None):
    """Porównaj kolejno wszystkie rekordy. Zmienny jest tylko czas i numer wpisu."""
    hashes = bytearray()
    control = bytearray()
    if expected is not None and (not isinstance(expected, bytes) or not expected or len(expected) % 32):
        return None
    for record, row in session_records(path, data):
        if expected is not None and len(hashes) == len(expected):
            control.extend(record)
            continue
        # Dokładna zgodność reprezentacji odrzuca m.in. powtórzone klucze JSON.
        if encode(row) + b"\n" != record:
            return None
        meta = {key: row.pop(key) for key in ("timestamp", "ordinal") if key in row}
        hashes.extend(hashlib.sha256(encode(row)).digest())
        if expected is not None:
            control.extend(encode(meta) + b"\n")
    if expected is None:
        return bytes(hashes)
    return bytes(control) if hashes == expected else None


def other_records(path, data, known, messages=None):
    """Przygotuj drugą kontrolę. Pełny oryginał zawsze skanujemy osobno."""
    from experimental.detections import CHAT, EXTENSIONS
    remainder = bytearray()
    quoted = unknown = 0
    for record, row in session_records(path, data):
        kind = row["type"]
        keys = set(quote_keys(record))
        if not keys:
            remainder.extend(record)
            continue
        if kind not in CHAT:
            return None
        # Dopuszczamy też dosłowną, stałą listę rozszerzeń z dokumentacji projektu.
        documented = EXTENSIONS in record and record.lower().count(b".wsf") == record.count(EXTENSIONS)
        if not documented and not keys <= known:
            unknown += 1
            quoted += bool(keys & known)
            continue
        quoted += 1
        # Zachowaj też resztę tej samej wiadomości, w tym załączniki i wyniki narzędzi.
        remainder.extend(re.sub(rb"\.wsf", b"    ", record, flags=re.I))
    if unknown:
        if messages is not None:
            messages.append(f"AI log • records with known quotes: {quoted}, "
                            f"records with unknown quotes: {unknown}. "
                            f"Review required • {path}")
        return None
    return bytes(remainder) if quoted else None
