"""Obsługa obu kwarantann w osobnym widoku."""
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

from .admin import RESTORE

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
        system = QLabel("Kwarantanna systemowa ClamAV")
        system.setObjectName("section")
        l.addWidget(system)
        self.qlist = QListWidget()
        l.addWidget(self.qlist)
        row = QHBoxLayout()
        for text, fn in (("Odśwież", self.refresh_quarantine), ("Przywróć zaznaczony", self.restore),
                         ("Usuń na stałe", self.delete)):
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
        local = QLabel("Kwarantanna monitora użytkownika (bez hasła)")
        local.setObjectName("section")
        l.addWidget(local)
        self.ulist = QListWidget()
        l.addWidget(self.ulist)
        row = QHBoxLayout()
        for text, fn in (("Przywróć zaznaczony", self.user_restore), ("Usuń na stałe", self.user_delete)):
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
            self.ulist.addItem("Nowy monitor nie jest dostępny w tej instalacji panelu.")
            return
        for row in quarantine.entries(self.user_store):
            # Nazwa pochodzi od autora pliku: bez znaków sterujących, które udawałyby kolejne wiersze.
            label = "".join(c if c.isprintable() else "?" for c in f"{row['path']}  —  {row['signature']}")
            item = QListWidgetItem(label)
            item.setData(Qt.ItemDataRole.UserRole, row["id"])
            self.ulist.addItem(item)
        if not self.ulist.count():
            self.ulist.addItem("(kwarantanna nowego monitora jest pusta)")

    def user_selected(self):
        item = self.ulist.currentItem()
        return item and item.data(Qt.ItemDataRole.UserRole), item and item.text()

    def user_restore(self):
        quarantine = self.backend()
        entry, label = self.user_selected()
        if not entry or not quarantine or not self.panel.ask_plain(
                "Przywrócić?", f"{label}\n\nTo plik uznany za zagrożenie. Wróci na dawne miejsce "
                "z poprzednimi uprawnieniami. Istniejący plik nie zostanie nadpisany. Przywracaj tylko "
                "przy pewności, że to fałszywy alarm."):
            return
        try:
            quarantine.restore(entry, self.user_store)
        except (OSError, ValueError) as exc:
            QMessageBox.warning(self, "Błąd przywracania", str(exc))
        self.refresh_user_quarantine()

    def user_delete(self):
        quarantine = self.backend()
        entry, label = self.user_selected()
        if not entry or not quarantine or not self.panel.ask_plain(
                "Usunąć?", f"Usunąć na stałe, bez możliwości odzyskania:\n{label}"):
            return
        try:
            quarantine.delete(entry, self.user_store)
        except (OSError, ValueError) as exc:
            QMessageBox.warning(self, "Błąd", str(exc))
        self.refresh_user_quarantine()

    def refresh_quarantine(self):
        self.refresh_user_quarantine()
        self.qlist.clear()
        try:
            for n in sorted(os.listdir(self.system_store)):
                self.qlist.addItem(n)
            if not self.qlist.count():
                self.qlist.addItem("(kwarantanna jest pusta)")
        except FileNotFoundError:
            self.qlist.addItem("Brak katalogu kwarantanny.")
        except OSError:
            self.qlist.addItem("Brak dostępu do /var/quarantine – wykonaj raz: "
                               "sudo setfacl -m u:$USER:rx /var/quarantine")

    def selected(self):
        it = self.qlist.currentItem()
        return it.text() if it and os.path.exists(os.path.join(self.system_store, it.text())) else None

    def restore(self):
        name = self.selected()
        if not name or not self.panel.excl_tab.isEnabled():
            return
        dst = self.panel.origin.get(name)
        back = bool(dst and os.path.isdir(os.path.dirname(dst)) and not os.path.lexists(dst))
        where = (f"na dawne miejsce\n{dst}\ni dopisany do listy dozwolonych (wszystkie identyczne kopie w systemie), "
                 "żeby nie trafił znowu do kwarantanny (do ~1 min, bez restartu usług)") if back else f"do\n{RESTORE_DIR}"
        if QMessageBox.question(
            self, "Przywrócić?",
            f"{name}\n\nTo plik uznany za wirusa. Zostanie odłożony {where}.\n"
            "Przywracaj tylko, jeśli jesteś pewien, że to fałszywy alarm.",
        ) != QMessageBox.StandardButton.Yes:
            return
        if back:
            self.panel.excl_tab.setEnabled(False)  # blokada podwójnego kliknięcia
            p = self.panel.admin_process()
            p.finished.connect(lambda code, _s, p=p: self.restore_done(code, bytes(p.readAllStandardError()).decode(errors="replace")))
            p.start("pkexec", ["sh", "-c", RESTORE, "_", dst, os.path.join(self.system_store, name), str(os.getuid())])
            return
        try:
            os.makedirs(RESTORE_DIR, mode=0o700, exist_ok=True)
        except OSError as exc:
            QMessageBox.warning(self, "Błąd przywracania", str(exc))
            return

        def done(ok, err):
            if ok:
                try:
                    subprocess.Popen(["xdg-open", RESTORE_DIR])
                except OSError:
                    QMessageBox.information(self, "Przywrócono", f"Plik zapisano w {RESTORE_DIR}")
            else:
                QMessageBox.warning(self, "Błąd", err)
            self.refresh_quarantine()
        # Plik docelowy tworzy użytkownik, bez nadpisywania istniejących danych.
        copy = """set -e
[ -f "$1" ] && [ ! -L "$1" ] || exit 2
setpriv --reuid="$3" --regid="$4" --clear-groups sh -c 'umask 077; set -C; cat > "$1"' _ "$2" < "$1"
rm -- "$1" """
        self.panel.root(["sh", "-c", copy, "_", os.path.join(self.system_store, name),
                   os.path.join(RESTORE_DIR, name), str(os.getuid()), str(os.getgid())], done)

    def restore_done(self, code, err):
        self.panel.excl_tab.setEnabled(True)
        if code == 0:
            QMessageBox.information(self, "Przywrócono", "Plik wrócił na dawne miejsce i nie będzie już wykrywany.")
        elif code not in (126, 127):
            QMessageBox.warning(self, "Błąd", err.strip() or f"kod {code}")
        self.refresh_quarantine()

    def delete(self):
        name = self.selected()
        if not name:
            return
        if QMessageBox.question(self, "Usunąć?", f"Usunąć na stałe:\n{name}") != QMessageBox.StandardButton.Yes:
            return

        def done(ok, err):
            if not ok:
                QMessageBox.warning(self, "Błąd", err)
            self.refresh_quarantine()
        self.panel.root(["rm", "--", os.path.join(self.system_store, name)], done)
