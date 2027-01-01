"""Wspólne elementy widoków i okien szczegółów."""

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QColor, QPainter, QPainterPath, QPen
from PyQt6.QtWidgets import (
    QDialog,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLayout,
    QLineEdit,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QStackedWidget,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)


class SpeedChart(QWidget):
    def __init__(self):
        super().__init__()
        self.points = ()
        self.setAccessibleName('Scan speed from the last 60 seconds')
        self.setFixedHeight(52)

    def paintEvent(self, event):
        if not self.points:
            return
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        color = QColor("#78b5ff" if self.palette().window().color().lightness() < 128 else "#185cb9")
        width, height = self.width() - 2, self.height() - 4
        top = max(1, max(value for _, value in self.points))
        end = self.points[-1][0]
        grid = QColor(color)
        grid.setAlpha(45)
        painter.setPen(grid)
        for i in range(5):
            x = 1 + width * i // 4
            painter.drawLine(x, 2, x, height + 2)
        painter.drawLine(1, height + 2, width + 1, height + 2)
        curve = QPainterPath()
        for i, (stamp, value) in enumerate(self.points):
            x = 1 + width * (1 - (end - stamp) / 60)
            y = 2 + height * (1 - value / top)
            if i:
                curve.lineTo(x, y)
            else:
                start = x
                curve.moveTo(x, y)
        painter.strokePath(curve, QPen(color, 2))
        curve.lineTo(width + 1, height + 2)
        curve.lineTo(start, height + 2)
        painter.fillPath(curve, grid)
        painter.end()


def plain_label(text, name=None):
    """Etykieta z danymi: zwykły tekst (znaczniki w nazwie pliku nie zmienią okna), do zaznaczenia i skopiowania."""
    label = QLabel(str(text))
    label.setTextFormat(Qt.TextFormat.PlainText)
    label.setWordWrap(True)
    label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    if name:
        label.setObjectName(name)
    if name and name.startswith("badge"):
        label.setWordWrap(False)
    return label


class TabPage(QWidget):
    """Minimum zależy od szerokości, ale ukryta karta nie narzuca go pozostałym."""

    def minimumSizeHint(self):
        size = super().minimumSizeHint()
        if self.layout():
            height = self.layout().minimumHeightForWidth(self.width())
            size.setHeight(max(size.height(), height))
        return size

    def resizeEvent(self, event):
        super().resizeEvent(event)
        if event.oldSize().width() != self.width():
            self.updateGeometry()


def disclosure(layout, title):
    """Sekcja zwijana bez zmiany stanu jej kontrolek."""
    body = TabPage()
    inner = QVBoxLayout(body)
    inner.setContentsMargins(4, 2, 4, 6)
    inner.setSpacing(8)
    return fold_widget(layout, title, body), inner


def fold_widget(layout, title, body):
    button = QPushButton()
    button.setObjectName("disclosure")
    button.setCheckable(True)
    layout.addWidget(button)
    layout.addWidget(body)

    def toggle(opened):
        body.setVisible(opened)
        button.setText(("▾   " if opened else "▸   ") + title)
        button.setAccessibleName(title)

    button.toggled.connect(toggle)
    toggle(False)
    return button


class PanelTabs(QTabWidget):
    def heightForWidth(self, width):
        # Qt domyślnie uwzględnia preferowaną wysokość wszystkich kart.
        return self.minimumSizeHint().height()


class PanelDialog(QDialog):
    def resizeEvent(self, event):
        super().resizeEvent(event)
        # SetMinimumSize pomija zawijany tekst: bez tego Qt ściska pola i ucina ich treść
        need = self.layout().totalHeightForWidth(event.size().width())
        if need > 0:
            self.setMinimumHeight(need)


def current_only(stack):
    """Minimum stosu (strony, karty) liczy się tylko z widocznej strony: krótka strona nie dostaje paska przewijania przez dłuższą ukrytą."""
    for i in range(stack.count()):
        page = stack.widget(i)
        policy = QSizePolicy.Policy.Preferred if page is stack.currentWidget() else QSizePolicy.Policy.Ignored
        page.setSizePolicy(policy, policy)


class PageStack(QStackedWidget):
    def heightForWidth(self, width):
        page = self.currentWidget()
        if page and page.layout():
            return max(page.minimumSizeHint().height(), page.layout().minimumHeightForWidth(width))
        return -1


def follow_current(stack):
    stack.currentChanged.connect(lambda _: current_only(stack))
    current_only(stack)


def fit_columns(table, stretch, elide=Qt.TextElideMode.ElideRight):
    """Kolumny według treści, jedna wypełnia resztę; za wąskie okno daje pasek przewijania, nie ucięte nagłówki."""
    table.setAlternatingRowColors(True)
    table.setShowGrid(False)
    table.verticalHeader().setDefaultSectionSize(max(34, table.fontMetrics().height() + 14))
    table.setMinimumHeight(150)  # miejsce na nagłówek, wiersze i przewijanie
    header = table.horizontalHeader()
    header.setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
    header.setSectionResizeMode(stretch, QHeaderView.ResizeMode.Stretch)
    label = table.horizontalHeaderItem(stretch).text()
    header.setMinimumSectionSize(max(80, header.fontMetrics().horizontalAdvance(label) + 32))
    table.setTextElideMode(elide)
    table.setWordWrap(False)


def make_dialog(parent, title, width=640, scroll=False):
    """Okno w stylu panelu: treść u góry, przyciski w stopce."""
    dialog = PanelDialog(parent)
    dialog.setWindowTitle(title)
    dialog.resize(width, 0)
    outer = QVBoxLayout(dialog)
    outer.setSizeConstraint(QLayout.SizeConstraint.SetMinimumSize)  # okno nie ucina treści
    outer.setContentsMargins(24, 20, 24, 20)
    outer.setSpacing(18)
    body, footer = QVBoxLayout(), QHBoxLayout()
    body.setSpacing(14)
    if scroll:
        content = QWidget()
        content.setLayout(body)
        area = QScrollArea()
        area.setWidgetResizable(True)
        area.setWidget(content)
        outer.addWidget(area, 1)
    else:
        outer.addLayout(body, 1)
    outer.addLayout(footer)
    return dialog, body, footer


def field_value(value):
    """Krótka wartość jako etykieta; długa (ścieżka, wersja) w polu tylko do odczytu: przewija się zamiast ucinać."""
    text = str(value)
    if len(text) <= 28:
        label = plain_label(text)
        label.setWordWrap(False)
        return label
    edit = QLineEdit(text)
    edit.setReadOnly(True)
    edit.setCursorPosition(0)  # bez podpowiedzi: Qt wziąłby nazwę pliku z <b> za HTML; pole przewija się samo
    edit.setObjectName("value")
    return edit


def add_fields(layout, pairs, columns=2):
    grid = QGridLayout()
    grid.setHorizontalSpacing(24)
    grid.setVerticalSpacing(12)
    row = col = 0
    for caption, value in pairs:
        cell = QVBoxLayout()
        cell.setSpacing(4)
        caption = plain_label(caption, "fieldCaption")
        caption.setWordWrap(False)
        cell.addWidget(caption)
        value = field_value(value)
        cell.addWidget(value)
        cell.addStretch()
        if isinstance(value, QLineEdit):  # długa wartość dostaje cały wiersz
            row, col = row + (col > 0), 0
            grid.addLayout(cell, row, 0, 1, columns)
            row += 1
            continue
        grid.addLayout(cell, row, col)
        row, col = (row + 1, 0) if col == columns - 1 else (row, col + 1)
    for column in range(columns):
        grid.setColumnStretch(column, 1)
    layout.addLayout(grid)
