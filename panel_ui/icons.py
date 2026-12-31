"""Ikony wektorowe panelu niezależne od motywu pulpitu."""
from functools import lru_cache

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QIcon, QPainter, QPixmap
from PyQt6.QtSvg import QSvgRenderer

PATHS = {
    "overview": "M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z",
    "shield": "M12 2L3.5 5.5V11Q4 18 12 22Q20 18 20.5 11V5.5Z M8 11l3 3 5-5",
    "network": "M9 2h6v6H9z M12 8v4 M5 16v-4h14v4 M2 16h6v6H2z M16 16h6v6h-6z",
    "upd": "M21 4v6h-6 M3 20v-6h6 M21 10A9 9 0 0 0 4 8 M3 14A9 9 0 0 0 20 16",
    "sel": "M5 10h14v11H5z M8 10V7a4 4 0 0 1 8 0v3 M12 14v3",
    "disk": "M2 14l4-10h12l4 10v6H2z M2 14h20 M6 17h1 M10 17h1",
    "ssh": "M2 4h20v16H2z M6 9l3 3-3 3 M12 15h5",
    "home": "M2 11L12 2l10 9 M5 9v12h5v-7h4v7h5V9",
    "system": "M2 4h20v13H2z M12 17v4 M8 21h8",
    "changes": "M3 4v6h6 M3 10a9 9 0 1 1 1 7 M12 7v5l4 2",
    "folder": "M2 5h8l2 3h10v12H2z",
}


@lru_cache(maxsize=64)
def icon(name, color, badge=None):
    dot = (f'<circle cx="20" cy="19" r="4.3" fill="{badge}" stroke="white" stroke-width="1.5"/>'
           if badge else "")
    svg = (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 25 25">'
           f'<path d="{PATHS[name]}" fill="none" stroke="{color}" stroke-width="1.8" '
           f'stroke-linejoin="round" stroke-linecap="round"/>{dot}</svg>')
    renderer = QSvgRenderer(svg.encode())
    pixmap = QPixmap(72, 72)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    renderer.render(painter)
    painter.end()
    return QIcon(pixmap)
