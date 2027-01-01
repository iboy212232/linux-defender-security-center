"""Obsługa obu kwarantann w osobnym widoku."""
import json
import os
import subprocess

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from .admin import RESTORE, admin_error

ROOT_STORE = "/root/quarantine"
LIST_SYSTEM = """
import json, os, stat
rows = []
for directory in ("/var/quarantine", "/root/quarantine"):
    try:
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except FileNotFoundError:
        continue
    try:
        for name in sorted(os.listdir(fd)):
            try:
                info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                continue
            if stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
                rows.append([directory, name])
    finally:
        os.close(fd)
print(json.dumps(rows))
"""
RESTORE_DIR = os.path.expanduser("~/.cache/przywrocone")


class QuarantinePage(QWidget):
    def __init__(self, panel, backend, system_store, user_store):
        super().__init__()
        self.panel = panel
        self.backend = backend
        self.system_store = system_store
        self.user_store = user_store
        l = QVBoxLayout(self)
        l.setContentsMargins(20, 20, 20, 20)
        l.setSpacing(12)
        system = QLabel('System ClamAV quarantine')
        system.setObjectName("section")
        heading = QHBoxLayout()
        heading.addWidget(system, 1)
        load = QPushButton('Load with admin privileges')
        load.setToolTip('Read file names from /var/quarantine and /root/quarantine using administrator authorization.')
        load.clicked.connect(self.load_system)
        heading.addWidget(load)
        l.addLayout(heading)
        self.qlist = QListWidget()
        l.addWidget(self.qlist)
        row = QHBoxLayout()
        for text, fn in (('Refresh', self.refresh_quarantine), ('Restore Selected', self.restore),
                         ('Remove Permanently', self.delete)):
            b = QPushButton(text)
            b.clicked.connect(fn)
            if fn == self.delete:
                b.setObjectName("danger")
            elif fn == self.restore:
                self.restore_button = b
            elif fn == self.refresh_quarantine:
                b.setObjectName("primary")
            row.addWidget(b)
        l.addLayout(row)
        local = QLabel('User monitor quarantine (without password)')
        local.setObjectName("section")
        l.addWidget(local)
        self.ulist = QListWidget()
        l.addWidget(self.ulist)
        row = QHBoxLayout()
        for text, fn in (('Restore Selected', self.user_restore), ('Remove Permanently', self.user_delete)):
            b = QPushButton(text)
            b.clicked.connect(fn)
            if fn == self.user_delete:
                b.setObjectName("danger")
            row.addWidget(b)
        l.addLayout(row)

    def refresh_user_quarantine(self):
        quarantine = self.backend()
        self.ulist.clear()
        if quarantine is None:
            self.ulist.addItem('The new monitor is not available in this panel installation.')
            return
        for row in quarantine.entries(self.user_store):
            # Nazwa pochodzi od autora pliku: bez znaków sterujących, które udawałyby kolejne wiersze.
            label = "".join(c if c.isprintable() else "?" for c in f"{row['path']}  —  {row['signature']}")
            item = QListWidgetItem(label)
            item.setData(Qt.ItemDataRole.UserRole, row["id"])
            self.ulist.addItem(item)
        if not self.ulist.count():
            self.ulist.addItem('(User monitor quarantine is empty)')

    def user_selected(self):
        item = self.ulist.currentItem()
        return item and item.data(Qt.ItemDataRole.UserRole), item and item.text()

    def user_restore(self):
        quarantine = self.backend()
        entry, label = self.user_selected()
        if not entry or not quarantine or not self.panel.ask_plain(
                'Restore?', f'{label}\n\nThis file is considered a threat. It will return to its former place with previous permissions. The existing file will not be overwritten. Restore only if you are sure this is a false positive.'):
            return
        try:
            quarantine.restore(entry, self.user_store)
        except (OSError, ValueError) as exc:
            QMessageBox.warning(self, 'Restore Error', str(exc))
        self.refresh_user_quarantine()

    def user_delete(self):
        quarantine = self.backend()
        entry, label = self.user_selected()
        if not entry or not quarantine or not self.panel.ask_plain(
                'Delete?', f'Remove permanently, without recovery:\n{label}'):
            return
        try:
            quarantine.delete(entry, self.user_store)
        except (OSError, ValueError) as exc:
            QMessageBox.warning(self, 'Error', str(exc))
        self.refresh_user_quarantine()

    def load_system(self):
        self.panel.setEnabled(False)
        proc = self.panel.admin_process()

        def finished(code, _status):
            self.panel.setEnabled(True)
            if code == 126:
                return
            try:
                if code:
                    raise ValueError(admin_error(code, bytes(proc.readAllStandardError()).decode(errors="replace"))
                                     or 'System quarantine cannot be read.')
                self.show_system(json.loads(bytes(proc.readAllStandardOutput())))
            except (ValueError, TypeError) as error:
                QMessageBox.warning(self, 'Quarantine', str(error))

        proc.finished.connect(finished)
        proc.start("pkexec", ["--disable-internal-agent", "/usr/bin/python3", "-I", "-c", LIST_SYSTEM])

    def show_system(self, rows):
        self.qlist.clear()
        for directory, name in rows:
            if directory not in (self.system_store, ROOT_STORE) or name in ("", ".", "..") or "/" in name:
                continue
            if name.startswith(".clamav-quarantine-lock."):
                continue
            path = os.path.join(directory, name)
            item = QListWidgetItem("".join(c if c.isprintable() else "?" for c in path))
            item.setData(Qt.ItemDataRole.UserRole, path)
            self.qlist.addItem(item)
        if not self.qlist.count():
            self.qlist.addItem('(no files in read folders)')

    def refresh_quarantine(self):
        self.refresh_user_quarantine()
        self.qlist.clear()
        try:
            with os.scandir(self.system_store) as entries:
                self.show_system(sorted((self.system_store, e.name) for e in entries if e.is_file(follow_symlinks=False)))
        except OSError:
            self.qlist.addItem('No access to /var/quarantine or no directory. Use the administrator read action.')

    def selected(self):
        it = self.qlist.currentItem()
        return it.data(Qt.ItemDataRole.UserRole) if it else None

    def restore(self):
        src = self.selected()
        if not src or not self.panel.excl_tab.isEnabled():
            return
        directory, name = os.path.split(src)
        origins = self.panel.root_origin if directory == ROOT_STORE else self.panel.origin
        dst = origins.get(name)
        back = bool(dst and os.path.isdir(os.path.dirname(dst)) and not os.path.lexists(dst))
        where = (f"to its original location\n{dst}\nand added to the allow list for all identical copies. "
                 "The reload may take up to a minute and does not restart services.") if back else f"to\n{RESTORE_DIR}"
        if not self.panel.ask_plain(
            "Restore?",
            f"{src}\n\nClamAV flagged this file as a threat. It will be restored {where}\n"
            "Restore only if you are sure this is a false positive.",
        ):
            return
        if back:
            self.panel.excl_tab.setEnabled(False)  # blokada podwójnego kliknięcia
            p = self.panel.admin_process()
            p.finished.connect(lambda code, _s, p=p: self.restore_done(code, admin_error(code, bytes(p.readAllStandardError()).decode(errors="replace"))))
            script = RESTORE.replace("/var/quarantine", ROOT_STORE) if directory == ROOT_STORE else RESTORE
            p.start("pkexec", ["--disable-internal-agent", "bash", "-c", script, "_", dst, src, str(os.getuid())])
            return
        try:
            os.makedirs(RESTORE_DIR, mode=0o700, exist_ok=True)
        except OSError as exc:
            QMessageBox.warning(self, 'Restore Error', str(exc))
            return

        def done(ok, err):
            if ok:
                try:
                    subprocess.Popen(["xdg-open", RESTORE_DIR])
                except OSError:
                    QMessageBox.information(self, 'Restored', f'File saved in {RESTORE_DIR}')
            else:
                QMessageBox.warning(self, 'Error', err)
            self.refresh_quarantine()
        # Plik docelowy tworzy użytkownik, bez nadpisywania istniejących danych.
        copy = """set -e
[ -f "$1" ] && [ ! -L "$1" ] || exit 2
setpriv --reuid="$3" --regid="$4" --clear-groups sh -c 'umask 077; set -C; cat > "$1"' _ "$2" < "$1"
rm -- "$1" """
        self.panel.root(["sh", "-c", copy, "_", src,
                   os.path.join(RESTORE_DIR, name), str(os.getuid()), str(os.getgid())], done)

    def restore_done(self, code, err):
        self.panel.excl_tab.setEnabled(True)
        if code == 0:
            QMessageBox.information(self, 'Restored', 'The file has returned to its original location and will no longer be detected.')
        elif code != 126:
            QMessageBox.warning(self, 'Error', err.strip() or f'code {code}')
        self.refresh_quarantine()

    def delete(self):
        src = self.selected()
        if not src:
            return
        if not self.panel.ask_plain('Delete?', f'Remove permanently:\n{src}'):
            return

        def done(ok, err):
            if not ok:
                QMessageBox.warning(self, 'Error', err)
            self.refresh_quarantine()
        self.panel.root(["rm", "--", src], done)
