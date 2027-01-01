"""Historia skanów, podgląd i eksport raportów."""
import hashlib
from io import BytesIO
import json
import os
import sqlite3
import tempfile
from contextlib import closing, contextmanager
from pathlib import Path

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from experimental import ai_settings
from .ai_logs import message_fingerprints, other_records, reference_keys, session_records, snapshot
from .legacy import legacy_text, read_report
from .widgets import TabPage, add_fields, fit_columns, make_dialog, plain_label


def complete_clean_scan(report):
    incremental = report.get("incremental")
    if incremental is None:  # Raporty sprzed dodania flagi, także skany z harmonogramu.
        incremental = report["label"].casefold().endswith(('changes scan', 'skan zmian'))
    return (report["status"] == 'Completed' and not report["found"] and not report.get("false_positives") and not incremental
            # Pliki pominięte jako niezmienione od czystego wyniku (cached) też są sprawdzone.
            and report["done"] + report.get("cached", 0) > 0 and report["done"] == report.get("total", report["done"])
            and not any(report.get(k) for k in ("limited", "denied", "omitted", "errors")))


def identity(path):
    """[ścieżka, st_dev, st_ino, rozmiar, mtime_ns] wykrytego pliku albo None, gdy już go nie ma."""
    try:
        st = os.lstat(path)
    except OSError:
        return None
    return [path, st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns]


def detected_paths(report):
    """Ścieżki wykryć z wierszy „ścieżka: SYGNATURA FOUND” albo None, gdy nie da się ich odczytać."""
    lines = report.get("detections")
    if not isinstance(lines, list) or not lines:
        return None
    paths = [line.rsplit(": ", 1)[0] for line in lines if isinstance(line, str) and ": " in line]
    return paths if len(paths) == len(lines) and all(os.path.isabs(p) for p in paths) else None


def files_gone(report):
    """Wszystkie wykryte pliki zniknęły spod swoich ścieżek."""
    paths = detected_paths(report)
    if not paths or len(paths) != report.get("found"):
        return False
    for path in paths:
        if "\ufffd" in path:
            return False  # nazwa spoza UTF-8 zniekształcona przy odczycie: ścieżki nie da się sprawdzić
        try:
            os.lstat(path)
            return False
        except (FileNotFoundError, NotADirectoryError):
            pass
        except OSError:
            return False  # np. brak dostępu: nie wiadomo, czy plik jest
    return True


def find_moved(roots, files):
    """(ścieżka, pełne) dla obiektu (urządzenie, i-węzeł) któregoś wykrytego pliku pod roots.

    Zmiana nazwy i przeniesienie w obrębie systemu plików zachowują i-węzeł, a touch go nie zmienia.
    pełne=False: któregoś katalogu nie udało się wyliczyć (brak dostępu, zniknął w trakcie,
    brak katalogu głównego). Prawa dostępu mogły się zmienić po przeniesieniu, więc nie zgadujemy."""
    wanted = {(dev, ino) for _path, dev, ino, *_ in files}
    inodes = {ino for _dev, ino in wanted}
    complete = True
    stack = [os.fsencode(root) for root in roots]
    while stack:
        folder = stack.pop()
        try:
            with os.scandir(folder) as entries:
                for entry in entries:
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                        elif entry.inode() in inodes:
                            st = entry.stat(follow_symlinks=False)
                            if (st.st_dev, st.st_ino) in wanted:
                                return os.fsdecode(entry.path), True
                    except OSError:
                        complete = False
        except OSError:
            complete = False
    return None, complete


def file_stamp(path):
    try:
        info = os.lstat(path)
        return info.st_dev, info.st_ino, info.st_ctime_ns
    except OSError:
        return None


def verified_version(path, item, decisions):
    """Wymagaj aktualnej decyzji i powiązania z dokładną wersją ze starego alarmu."""
    current = identity(path)
    if not current:
        return False
    try:
        sample = snapshot(path)
    except OSError:
        return False
    if not sample or current != identity(path):
        return False
    digest = hashlib.sha256(sample[0]).hexdigest()
    for check in decisions:
        if check.get("sha256") != digest or check.get("identity", item) != current:
            continue
        if current == item:
            return True
        # Samo trafienie pod tą samą ścieżką nie wystarczy. Stary plik musiał
        # zostać zweryfikowany, a bieżąca kontrola musi opierać się na jego SHA.
        base = check.get("reviewed_sha256")
        if base and (check.get("metadata_checked") or check.get("append_checked")):
            if any(old.get("identity") == item and old.get("sha256") == base for old in decisions):
                return True
    return False


def after_reviews(reports, checked=None):
    """Odejmij wyłącznie trafienia tej samej wersji pliku zweryfikowane później."""
    if not ai_settings.enabled():
        yield from reports
        return
    reviewed = {}
    for report in reports:
        lines = report.get("detections") or []
        files = report.get("detected_files") or []
        if reviewed and report["found"] and len(lines) == len(files) == report["found"]:
            pending = []
            for line, item in zip(lines, files):
                path = line.rsplit(": ", 1)[0]
                decisions = reviewed.get(line, ())
                if decisions and item and checked is not None:
                    checked.setdefault(path, file_stamp(path))
                if not (decisions and item and verified_version(path, item, decisions)):
                    pending.append((line, item))
            if len(pending) != len(lines):
                report = dict(report, found=len(pending), detections=[x[0] for x in pending],
                              detected_files=[x[1] for x in pending])
        yield report
        for check in report.get("false_positives", []):
            if isinstance(check, dict) and isinstance(check.get("detection"), str):
                reviewed.setdefault(check["detection"], []).append(check)


def unresolved_detection(reports, resolved=lambda report: False):
    """Czytaj od najnowszego. Czysty raport musi obejmować wszystkie pierwotne cele.

    resolved(report): wykrycie rozwiązane poza skanem (np. pliki usunięte)."""
    clean = {}
    for report in reports:
        roots = report.get("roots")
        known = isinstance(roots, list) and roots and all(
            isinstance(path, str) and os.path.isabs(path) for path in roots)
        scope = frozenset(roots) if known else None
        context = report.get("scope_context", "")
        if report["found"]:
            if (not scope or not any(scope <= checked for checked in clean.get(context, ()))) \
                    and not resolved(report):
                return report
        elif scope and complete_clean_scan(report):
            clean.setdefault(context, set()).add(scope)
    return None


class ScanHistory:
    """Lokalne raporty. Połączenie istnieje tylko podczas odczytu lub zapisu."""
    def __init__(self, path):
        self.path = path
        self._summary_key = None

    @contextmanager
    def connect(self):
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd = os.open(self.path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        os.close(fd)
        with closing(sqlite3.connect(self.path, timeout=0.25)) as db, db:
            db.execute("""CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT, started TEXT NOT NULL,
                label TEXT NOT NULL, status TEXT NOT NULL, done INTEGER NOT NULL,
                found INTEGER NOT NULL, report TEXT NOT NULL)""")
            db.execute("""CREATE TABLE IF NOT EXISTS reviewed_logs (
                detection TEXT PRIMARY KEY, digest TEXT NOT NULL)""")
            db.execute("""CREATE TABLE IF NOT EXISTS reviewed_messages (
                detection TEXT PRIMARY KEY, digest TEXT NOT NULL, fingerprints BLOB NOT NULL)""")
            yield db

    def reviewed_log(self, line, references=None, messages=None):
        """Skrót, rekordy do dodatkowego skanu, ctime oraz rodzaj weryfikacji."""
        if not ai_settings.enabled():
            return None
        try:
            if references is not None:
                from experimental.detections import SIGNATURE
                if line.rpartition(": ")[2] != SIGNATURE:
                    references = None
            with self.connect() as db:
                row = db.execute("SELECT digest FROM reviewed_logs WHERE detection=?", (line,)).fetchone()
                if not row and references is not None and not references:
                    rows = db.execute("SELECT detection,digest FROM reviewed_logs").fetchall()
                    references["keys"] = reference_keys(rows)
            if not row and references is None:
                return None
            path = line.rsplit(": ", 1)[0]
            sample = snapshot(path)
            if not sample:
                return None
            data, changed = sample
            digest = hashlib.sha256(data).hexdigest()
            if not row:
                extra = other_records(path, data, references["keys"], messages)
                return (digest, extra, changed, None, "auto_ai") if extra else None
            if digest == row[0]:
                self.remember_messages(line, row[0], path, data)
                return digest, b"", changed, None, "manual"
            # Dawne decyzje zawierają tylko SHA-256. Szukaj granicy rekordu jednym przejściem.
            if not data.endswith(b"\n"):
                return None
            prefix = hashlib.sha256()
            start = 0
            for record in BytesIO(data):
                prefix.update(record)
                start += len(record)
                if record.endswith(b"\n") and prefix.hexdigest() == row[0]:
                    break
            else:
                with self.connect() as db:
                    saved = db.execute("SELECT fingerprints FROM reviewed_messages WHERE detection=? AND digest=?",
                                       (line, row[0])).fetchone()
                if saved and references is not None:
                    control = message_fingerprints(path, data, saved[0])
                    if control:
                        return digest, control, changed, row[0], "metadata_checked"
                if messages is not None:
                    messages.append("The previously reviewed part of this AI log has changed. "
                                    "Review required • " + line)
                return None
            # Sprawdź dopisek w kontekście nagłówka i ścieżki całej sesji.
            for _ in session_records(path, data):
                pass
            self.remember_messages(line, row[0], path, data[:start])
            return digest, data[start:], changed, row[0], "append_checked"
        except (OSError, sqlite3.Error, ValueError, RecursionError, RuntimeError, ImportError):
            return None

    def remember_messages(self, line, digest, path, data):
        """Punktem odniesienia może być tylko wersja z ręcznej weryfikacji."""
        from experimental.detections import SIGNATURE
        if line.rpartition(": ")[2] != SIGNATURE:
            return
        try:
            with self.connect() as db:
                if db.execute("SELECT 1 FROM reviewed_messages WHERE detection=? AND digest=?",
                              (line, digest)).fetchone():
                    return
                hashes = message_fingerprints(path, data)
                if hashes:
                    db.execute("""INSERT OR REPLACE INTO reviewed_messages
                                  SELECT detection, digest, ? FROM reviewed_logs WHERE detection=? AND digest=?""",
                               (hashes, line, digest))
        except (OSError, sqlite3.Error, ValueError, RecursionError, RuntimeError):
            pass  # Brak dodatkowego porównania nie unieważnia zgodnego SHA-256.

    def add(self, report):
        with self.connect() as db:
            db.execute("""INSERT INTO scans (started,label,status,done,found,report)
                          VALUES (:started,:label,:status,:done,:found,:report)""",
                       {**report, "report": json.dumps(report)})

    def page(self, offset, limit):
        if not self.path.exists():
            return []
        with self.connect() as db:
            rows = db.execute("""SELECT id,started,label,status,done,found FROM scans
                                 ORDER BY id DESC LIMIT ? OFFSET ?""", (limit, offset)).fetchall()
            return [(key, stamp, legacy_text(label), legacy_text(status), done, found)
                    for key, stamp, label, status, done, found in rows]

    def summary(self, resolved=lambda report: False):
        """Najnowsza próba, ostatnia nieanulowana i najnowsze niewyjaśnione wykrycie."""
        if not self.path.exists():
            return None, None, None
        with self.connect() as db:
            # Panel odświeża się co 5 s. Raporty są tylko dodawane (AUTOINCREMENT)
            # lub usuwane, więc nie analizuj ponownie niezmienionej historii.
            db.execute("BEGIN")
            last, count = db.execute("SELECT (SELECT max(id) FROM scans), (SELECT count(*) FROM scans)").fetchone()
            info = self.path.stat()
            key = last, count, info.st_ino, info.st_mtime_ns, ai_settings.enabled()
            if key == self._summary_key and all(
                    file_stamp(path) == stamp for path, stamp in self._checked_files.items()):
                attempt, newest, reports = self._summary
                # Pliki mogą zniknąć bez zmiany historii: regułę liczymy przy każdym odczycie.
                return attempt, newest, unresolved_detection(reports, resolved)
            if not count:
                return None, None, None
            attempt = read_report(db.execute("SELECT report FROM scans WHERE id=?", (last,)).fetchone()[0])
            attempt["_id"] = last
            newest = attempt
            if attempt["status"] == "Cancelled":
                row = db.execute("SELECT report FROM scans WHERE status NOT IN ('Cancelled', 'Anulowano') "
                                 "ORDER BY id DESC LIMIT 1").fetchone()
                newest = read_report(row[0]) if row else None
            # Późniejsze raporty mogą zawierać weryfikację wcześniejszych trafień.
            rows = db.execute("""SELECT id, report FROM scans
                                 WHERE id >= (SELECT min(id) FROM scans WHERE found > 0)
                                 ORDER BY id DESC""")
            checked = {}
            reports = list(after_reviews((dict(read_report(row[1]), _id=row[0]) for row in rows), checked))
            self._checked_files = checked
            self._summary = attempt, newest, reports
            self._summary_key = key
            return attempt, newest, unresolved_detection(reports, resolved)

    def get(self, key):
        with self.connect() as db:
            row = db.execute("SELECT report FROM scans WHERE id=?", (key,)).fetchone()
        if not row:
            raise ValueError('That report is gone.')
        return read_report(row[0])

    def remove(self, key):
        with self.connect() as db:
            db.execute("DELETE FROM scans WHERE id=?", (key,))


def retry_summary(r):
    return (f"Round {r['round']} (limit {r['seconds'] // 60} min per file) • time {r['duration']:.1f} s "
            f"• checked {r['processed']}/{r['total']} • OK {r['clean']} • saved {r['saved']} "
            f"• copies {r['copies']} • detections {r['found']} • limits {r['limited']} • errors {r['errors']}")


def performance_lines(data):
    if "list_seconds" not in data:
        return []
    cached = data.get("cached", 0)
    hits = data.get("hash_hits", 0)
    count = cached + data["total"]
    lines = [
        f"Collecting the list: {data['list_seconds']:.2f} s • Scanning: {data['scan_seconds']:.2f} s (stages may overlap)",
        f'Cache hits: {(cached + hits) / max(count, 1):.1%} of the list (inode: {cached}, SHA-256: {hits})',
    ]
    lines.extend(retry_summary(r) for r in data.get("retries", []))
    if data.get("volatile_skipped"):
        lines.append('Browser caches and selected LevelDB databases were excluded.')
    if data.get("socket_used"):
        lines.extend([
            f"Socket failures with batch transition to clamdscan: {data['socket_failures']}",
            f"Total time of tasks exceeding the analysis limit: {data['limit_seconds']:.2f} s",
        ])
    return lines


def slowest_lines(data):
    return [f"{seconds:.3f} s  {path}" for seconds, path in data.get("slowest", ())]


def reviewed_lines(data, automatic=False):
    return [f"{item['detection']}  •  SHA-256 {item['sha256']}"
            + (f"  •  {item['reason']}" if item.get("reason") else "")
            for item in data.get("false_positives", ())
            if bool(item.get("auto_ai")) == automatic]


def omission_lines(data):
    # JSON zachowuje jedną linię także dla nazw zawierających CR lub LF.
    return [f"{json.dumps(item['path'], ensure_ascii=False)} — {item['reason']}"
            for item in data.get("omissions", ())]


def report_text(data):
    lines = [
        'ClamAV scan report',
        f"{data['label']}  •  {data['status']}",
        f"Started: {data['started']}    Completed: {data['ended']}",
        f"Scope: {', '.join(data['roots'])}",
        f"Engine: {data['engine']}    Profile: {data['profile'] or '—'}",
        f"ClamAV version: {data['version'] or 'no data'}",
        "",
        f"Progress: {data['done']} / {data['total']} Detections: {data['found']}",
        f"Errors: {data['errors']}    No verdict: {data.get('limited', 0)}    No access: {data['denied']}    Other omissions: {data['omitted']}",
        f"Active time: {data['seconds']:.2f} s File size: {data['bytes']:,} B",
        f"Mean: {data['average']:.1f} files/s    Maximum: {data['peak']:.1f} files/s",
        "", data["result"],
    ]
    lines.extend(performance_lines(data))
    if data.get("changed_details"):
        lines.extend(["", 'Files changed during scanning', *data["changed_details"]])
    if data.get("retry_details"):
        lines.extend(["", 'Re-analysis • OK results', *data["retry_details"]])
    if data.get("slowest"):
        lines.extend(["", 'Slowest files through the socket', *slowest_lines(data)])
    if data["detections"]:
        lines.extend(["", 'Detections', *data["detections"]])
    if reviewed_lines(data):
        lines.extend(["", 'Verified false positives', *reviewed_lines(data)])
    if reviewed_lines(data, True):
        lines.extend(["", 'Automatically verified AI false positives', *reviewed_lines(data, True)])
    if data.get("omissions"):
        lines.extend(["", 'Other omissions by path and reason', *omission_lines(data)])
    if data["messages"]:
        lines.extend(["", 'Scan messages', *data["messages"]])
    return "\n".join(lines) + "\n"


def export_report(path, data):
    text = json.dumps(data, ensure_ascii=False, indent=2) if path.suffix.lower() == ".json" else report_text(data)
    with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
        target = Path(tmp) / "report"
        with target.open("x", encoding="utf-8") as f:
            os.fchmod(f.fileno(), 0o600)
            f.write(text)
        target.replace(path)


def duration_text(seconds):
    s = int(seconds)
    return f'{s // 3600} hour {s % 3600 // 60} min' if s >= 3600 else f"{s // 60} min {s % 60} s"


class HistoryPage(TabPage):
    PAGE_SIZE = 50

    def __init__(self, path):
        super().__init__()
        self.store = ScanHistory(path)
        self.offset = 0
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 14)
        top = QHBoxLayout()
        self.caption = QLabel()
        self.caption.setObjectName("section")
        self.caption.setWordWrap(True)
        top.addWidget(self.caption, 1)
        self.newer = QPushButton('← Newer')
        self.older = QPushButton('Older →')
        self.newer.clicked.connect(lambda: self.refresh(self.offset - self.PAGE_SIZE))
        self.older.clicked.connect(lambda: self.refresh(self.offset + self.PAGE_SIZE))
        top.addWidget(self.newer)
        top.addWidget(self.older)
        layout.addLayout(top)
        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(["No. and date", 'Type of scan', 'Result', 'Files', 'Detections'])
        self.table.verticalHeader().hide()
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        fit_columns(self.table, 1)
        self.table.cellDoubleClicked.connect(lambda *_: self.preview())
        layout.addWidget(self.table)
        actions = QHBoxLayout()
        self.open_btn = QPushButton('See report')
        self.open_btn.setObjectName("primary")
        self.open_btn.clicked.connect(self.preview)
        self.export_btn = QPushButton("Export…")
        self.export_btn.clicked.connect(self.export)
        self.remove_btn = QPushButton('Delete Entry')
        self.remove_btn.setObjectName("danger")
        self.remove_btn.clicked.connect(self.remove)
        actions.addWidget(self.open_btn)
        actions.addWidget(self.export_btn)
        actions.addStretch()
        actions.addWidget(self.remove_btn)
        layout.addLayout(actions)

    def showEvent(self, event):
        super().showEvent(event)
        self.refresh()

    def refresh(self, offset=0):
        self.offset = max(0, offset)
        try:
            rows = self.store.page(self.offset, self.PAGE_SIZE + 1)
            if not rows and self.offset:
                return self.refresh()
            title = (f'Scan history •  {self.offset + 1}–{self.offset + min(len(rows), self.PAGE_SIZE)}'
                     if rows else 'This is where the reports will appear after the scans have been completed.')
        except (sqlite3.Error, OSError) as exc:
            rows = []
            title = f"You can't read the story. {exc}"
        self.caption.setText(title)
        self.newer.setEnabled(self.offset > 0)
        self.older.setEnabled(len(rows) > self.PAGE_SIZE)
        self.table.setRowCount(min(len(rows), self.PAGE_SIZE))
        for i, (key, stamp, label, status, done, found) in enumerate(rows[:self.PAGE_SIZE]):
            for j, value in enumerate((f"#{key}  {stamp[:16].replace('T', ' ')}", label, status, done, found)):
                item = QTableWidgetItem(str(value))
                item.setData(Qt.ItemDataRole.UserRole, key)
                self.table.setItem(i, j, item)
        for button in (self.open_btn, self.export_btn, self.remove_btn):
            button.setEnabled(bool(rows))
        if rows:
            self.table.selectRow(0)

    def selected_id(self):
        item = self.table.item(self.table.currentRow(), 0)
        return item.data(Qt.ItemDataRole.UserRole) if item else None

    def selected_report(self):
        try:
            return self.store.get(self.selected_id())
        except (sqlite3.Error, OSError, ValueError) as exc:
            QMessageBox.warning(self, 'History', str(exc))

    def preview(self):
        report = self.selected_report()
        if not report:
            return
        number = lambda n: f"{n:,}".replace(",", " ")
        dialog, body, footer = make_dialog(self, 'Scan report', 820, scroll=True)
        head = QHBoxLayout()
        title = plain_label(report["label"])
        title.setStyleSheet("font-size: 16px; font-weight: bold")
        status = report["status"]
        head.addWidget(title, 1)
        head.addWidget(plain_label(status, "badge" if report["found"] or status == 'Error' else
                                   "badgeOk" if status == 'Completed' else "badgeWarn"), 0, Qt.AlignmentFlag.AlignVCenter)
        body.addLayout(head)
        stats = QHBoxLayout()
        for caption, value in (("Checked", f"{number(report['done'])} / {number(report['total'])}"),
                               ('Detections', report["found"]), ('No access', report["denied"]),
                               ('Time', duration_text(report["seconds"]))):
            box = QWidget()
            box.setObjectName("statBox")
            box.setAttribute(Qt.WidgetAttribute.WA_StyledBackground)
            cell = QVBoxLayout(box)
            cell.setContentsMargins(12, 10, 12, 10)
            cell.addWidget(plain_label(caption, "fieldCaption"))
            cell.addWidget(plain_label(value, "statValue"))
            stats.addWidget(box, 1)
        body.addLayout(stats)
        add_fields(body, [('Started', report["started"].replace("T", " ")[:16]),
                          ('Completed', report["ended"].replace("T", " ")[:16]),
                          ('Scope', ", ".join(report["roots"])),
                          ('Engine', report["engine"] + (f" · profile {report['profile']}" if report["profile"] else "")),
                          ('Version', report["version"] or 'no data available'),
                          ('No verdict', report.get("limited", 0)), ('Errors', report["errors"]),
                          ('Other omissions', report["omitted"]),
                          ('Average/max.', f"{report['average']:.1f} / {report['peak']:.1f} files/s")], 3)
        body.addWidget(plain_label(report["result"], "hint"))
        for line in performance_lines(report):
            body.addWidget(plain_label(line, "hint"))
        for heading, lines, folded in (('Detections', report["detections"], False),
                                       ('Verified false positives', reviewed_lines(report), True),
                                       ('Automatically verified AI false positives', reviewed_lines(report, True), True),
                                       ('Files changed during scanning', report.get("changed_details", []), True),
                                       ('Re-analysis • OK results', report.get("retry_details", []), True),
                                       ('Slowest files through the socket', slowest_lines(report), True),
                                       ('Other omissions by path and reason', omission_lines(report), True),
                                       ('Scan messages', report["messages"], True)):
            if not lines:
                continue
            text = QPlainTextEdit(readOnly=True)
            text.setPlainText("\n".join(lines))
            text.setMaximumHeight(150)
            toggle = QPushButton(f"{heading} ({len(lines)})")
            toggle.setObjectName("fold")
            toggle.setCheckable(True)
            toggle.toggled.connect(text.setVisible)
            toggle.setChecked(not folded)
            text.setVisible(not folded)
            body.addWidget(toggle)
            body.addWidget(text)
        export = QPushButton("Export…")
        export.clicked.connect(self.export)
        close = QPushButton('Close')
        close.setObjectName("primary")
        close.clicked.connect(dialog.accept)
        footer.addWidget(export)
        footer.addStretch()
        footer.addWidget(close)
        # Treść przewija się wewnątrz okna, a przyciski pozostają widoczne.
        screen = dialog.screen().availableGeometry()
        content_height = body.sizeHint().height()
        chrome_height = footer.sizeHint().height() + 40 + dialog.layout().spacing() + 4
        dialog.resize(min(820, int(screen.width() * 0.9)),
                      min(content_height + chrome_height, int(screen.height() * 0.8)))
        dialog.exec()
        dialog.deleteLater()

    def export(self):
        report = self.selected_report()
        if not report:
            return
        name, kind = QFileDialog.getSaveFileName(self, 'Save Report', f'scan-{self.selected_id()}',
                                                 'Text (*.txt);;JSON (*.json)')
        if not name:
            return
        path = Path(name)
        if path.suffix.lower() not in (".txt", ".json"):
            path = Path(name + (".json" if "json" in kind else ".txt"))
            if path.exists() and QMessageBox.question(self, 'Replace the file?', str(path)) != QMessageBox.StandardButton.Yes:
                return
        try:
            export_report(path, report)
        except OSError as exc:
            QMessageBox.warning(self, 'Export report', str(exc))

    def remove(self):
        key = self.selected_id()
        if key is None or QMessageBox.question(self, 'Delete the entry?', 'Delete the selected history report?',
                                               defaultButton=QMessageBox.StandardButton.No) != QMessageBox.StandardButton.Yes:
            return
        try:
            self.store.remove(key)
            self.refresh(self.offset)
        except (sqlite3.Error, OSError) as exc:
            QMessageBox.warning(self, 'History', str(exc))
