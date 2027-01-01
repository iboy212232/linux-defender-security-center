"""Test conversation logs without accessing real sessions."""
import json
from unittest.mock import patch

import pytest

from experimental import detections
from panel_ui.ai_logs import MAX_RECORD, message_fingerprints, other_records, quote_keys, session_records

SESSION = "0fcb5f89-2178-4883-bf5a-1492a83ca955"
PARENT = "84442ba5-1a71-445e-bdcc-84c6ce978193"


def log(*records):
    return b"".join(json.dumps(r, separators=(",", ":")).encode() + b"\n" for r in records)


def test_codex_guardian(tmp_path):
    path = tmp_path / f"rollout-{SESSION}.jsonl"
    meta = dict(id=SESSION, session_id=PARENT, source={"subagent": {"other": "guardian"}})
    message = dict(type="response_item", payload=dict(type="message", role="user", content="hello"))

    def check(**changes):
        return message_fingerprints(path, log(dict(type="session_meta", payload={**meta, **changes}), message))

    with patch.object(detections, "SESSION", tmp_path):
        assert check()
        assert check() != check(session_id=SESSION)
        for change in (dict(id=PARENT), dict(session_id="wrong"), dict(session_id=None),
                       dict(source="cli"), dict(source={"subagent": {}})):
            with pytest.raises(ValueError):
                check(**change)


def test_claude_subagent(tmp_path):
    path = tmp_path / "project" / SESSION / "subagents" / "agent-abc123.jsonl"
    row = dict(type="assistant", message=dict(role="assistant", content="ok"),
               sessionId=SESSION, agentId="abc123", isSidechain=True)
    with patch.object(detections, "CLAUDE", tmp_path):
        assert message_fingerprints(path, log(row))
        for change in (dict(sessionId=PARENT), dict(agentId="bad"), dict(isSidechain=False),
                       dict(message=dict(role="user")), dict(agentId=None)):
            with pytest.raises(ValueError):
                list(session_records(path, log({**row, **change})))
        with pytest.raises(ValueError):
            list(session_records(path, log(row, dict(type="system", agentId="bad"))))


def test_quote_control_preserves_message_and_rejects_unknown_context(tmp_path):
    path = tmp_path / (SESSION + ".jsonl")
    row = dict(type="user", sessionId=SESSION,
               message=dict(role="user", content="prefix " + detections.EXTENSIONS.decode() + " suffix"),
               attachment="also checked")
    data = log(row)
    with patch.object(detections, "CLAUDE", tmp_path):
        control = other_records(path, data, set())
        assert len(control) == len(data)
        assert json.loads(control)["attachment"] == "also checked"
        assert b"prefix" in control and b"suffix" in control
        assert not list(quote_keys(control))
        unknown = data.replace(b".bat", b"test")
        messages = []
        assert other_records(path, data + unknown, set(), messages) is None
        assert "unknown quotes: 1" in messages[0]
        assert other_records(path, unknown, set(quote_keys(unknown)))


def test_record_size_and_incomplete_input(tmp_path):
    path = tmp_path / (SESSION + ".jsonl")
    data = log(dict(type="user", sessionId=SESSION, message=dict(role="user", content="x" * 1100000)))
    with patch.object(detections, "CLAUDE", tmp_path):
        assert message_fingerprints(path, data)
        for invalid in (data[:-1], data.replace(b"x" * 1100000, b"x" * MAX_RECORD)):
            with pytest.raises(ValueError):
                list(session_records(path, invalid))


def test_calendar_validation_including_appends(tmp_path):
    path = tmp_path / (SESSION + ".jsonl")
    row = dict(type="user", sessionId=SESSION, message=dict(role="user", content="ok"))
    with patch.object(detections, "CLAUDE", tmp_path):
        expected = message_fingerprints(path, log(row))
        valid = dict(row, timestamp="2024-02-29T23:59:59.123456789Z")
        assert message_fingerprints(path, log(valid), expected)
        for stamp in ("2025-02-29T00:00:00Z", "2024-04-31T12:00:00Z", "2024-13-01T00:00:00Z",
                      "2024-01-01T24:00:00Z", "2024-01-01T00:60:00Z", "2024-01-01T00:00:60Z"):
            bad = dict(row, timestamp=stamp)
            with pytest.raises(ValueError):
                message_fingerprints(path, log(bad), expected)
            with pytest.raises(ValueError):
                message_fingerprints(path, log(valid, bad), expected)


def test_review_chain_requires_matching_base_and_current_file(tmp_path):
    import hashlib
    from panel_ui.history import after_reviews, identity

    path = tmp_path / "session.jsonl"
    hit = f"{path}: {detections.SIGNATURE}"
    other = f"{path}: Other FOUND"
    path.write_bytes(b"old")
    original = identity(str(path))
    report = dict(found=2, detections=[hit, other], detected_files=[original, original])
    base = dict(detection=hit, identity=original, sha256=hashlib.sha256(b"old").hexdigest())
    path.write_bytes(b"new version")
    current = dict(detection=hit, identity=identity(str(path)), metadata_checked=True,
                   sha256=hashlib.sha256(path.read_bytes()).hexdigest(), reviewed_sha256=base["sha256"])

    def remaining(*reviews):
        rows = [dict(found=0, false_positives=[r]) for r in reviews]
        with patch("experimental.ai_settings.enabled", return_value=True):
            return list(after_reviews([*rows, report]))[-1]["detections"]

    assert remaining(current, base) == [other]
    assert remaining(current) == [hit, other]
    assert remaining(dict(current, reviewed_sha256="wrong"), base) == [hit, other]
    assert remaining(current, dict(base, identity=None)) == [hit, other]
    path.write_bytes(b"third version")
    assert remaining(current, base) == [hit, other]


def test_review_requires_opt_in_and_matching_session(tmp_path):
    import hashlib
    from experimental import ai_settings
    from panel_ui.history import ScanHistory

    store = ScanHistory(tmp_path / "history.sqlite3")
    path = tmp_path / (SESSION + ".jsonl")
    hit = f"{path}: {detections.SIGNATURE}"
    row = dict(type="user", sessionId=SESSION, message=dict(role="user", content="test"))
    original = log(row)
    path.write_bytes(original)
    with store.connect() as db:
        db.execute("INSERT INTO reviewed_logs VALUES (?,?)", (hit, hashlib.sha256(original).hexdigest()))
    with patch.object(ai_settings, "SETTING", tmp_path / "setting"), patch.object(detections, "CLAUDE", tmp_path):
        assert store.reviewed_log(hit, {}) is None
        ai_settings.set_enabled(True)
        assert store.reviewed_log(hit, {})[-1] == "manual"
        path.write_bytes(log(dict(row, ordinal=1)))
        assert store.reviewed_log(hit, {})[-1] == "metadata_checked"
        ai_settings.set_enabled(False)
        assert store.reviewed_log(hit, {}) is None
        ai_settings.set_enabled(True)
        path.write_bytes(log(row, dict(row, sessionId=PARENT)))
        assert store.reviewed_log(hit, {}) is None


def test_codex_appends_require_valid_messages_and_matching_ids(tmp_path):
    import hashlib
    from panel_ui.history import ScanHistory

    path = tmp_path / f"rollout-{SESSION}.jsonl"
    hit = f"{path}: {detections.SIGNATURE}"
    header = dict(type="session_meta", payload=dict(id=SESSION))
    msg = dict(type="message", role="user", content="hello")
    original = log(header, dict(type="response_item", payload=msg))
    store = ScanHistory(tmp_path / "history.sqlite3")
    with store.connect() as db:
        db.execute("INSERT INTO reviewed_logs VALUES (?,?)", (hit, hashlib.sha256(original).hexdigest()))
    with patch.object(detections, "SESSION", tmp_path), patch("experimental.ai_settings.enabled", return_value=True):
        path.write_bytes(original)
        assert store.reviewed_log(hit, {})[-1] == "manual"
        changed = original.replace(b'"type":"session_meta"', b'"ordinal":1,"type":"session_meta"')
        for prefix in (original, changed):
            for bad in (dict(type="message"), dict(msg, session_id=PARENT), dict(msg, sessionId=PARENT),
                        dict(msg, role=None), dict(msg, content=" "), dict(msg, content=[]),
                        dict(msg, content=[{"type": "input_text"}]), dict(msg, content=[{}])):
                path.write_bytes(prefix + log(dict(type="response_item", payload=bad)))
                assert store.reviewed_log(hit, {}) is None
            path.write_bytes(prefix + log(dict(type="response_item", session_id=PARENT, payload=msg)))
            assert store.reviewed_log(hit, {}) is None
            parts = [dict(type="input_text", text="test"), dict(type="input_image", image_url="test")]
            extra = log(dict(type="response_item", payload=dict(msg, session_id=SESSION, content=parts)))
            path.write_bytes(prefix + extra)
            assert store.reviewed_log(hit, {})[1].endswith(extra)
