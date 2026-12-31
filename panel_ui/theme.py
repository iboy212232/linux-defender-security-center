"""Kolory i style panelu."""


def apply_theme(panel):
    dark = panel.palette().window().color().lightness() < 128
    panel.good, panel.bad = ("#4ade80", "#f87171") if dark else ("#15803d", "#b91c1c")
    panel.muted = "#aab5c3" if dark else "#475569"
    panel.warn = "#fb923c" if dark else "#c2410c"
    surface, edge, hover = (("#161d26", "#27313d", "#1e2630") if dark else
                            ("#ffffff", "#e7ebf0", "#eef2f7"))
    panel.accent = accent = "#8fb3ff" if dark else "#1d4ed8"
    fill = "#2f5fd6" if dark else "#1d4ed8"  # tło przycisku głównego pod białym tekstem
    soft = "#1b2740" if dark else "#eef2ff"
    line = "#34404f" if dark else "#d5dbe3"
    ink = "#e6edf5" if dark else "#0f172a"
    canvas = "#0e131a" if dark else "#f6f7f9"
    panel.soft = {panel.good: "#10301e" if dark else "#ecfdf3", panel.bad: "#3b1717" if dark else "#fef2f2"}
    panel.soft.update({panel.warn: "#3a2112" if dark else "#fff1e8", accent: soft})
    panel.setStyleSheet(f"""
        Panel, QScrollArea#pages, QScrollArea#pages > QWidget > QStackedWidget {{ background: {canvas}; }}
        QWidget#side {{ background: {surface}; border-right: 1px solid {edge}; }}
        QLabel#brand {{ color: {accent}; font-size: 15px; font-weight: bold; padding: 4px 12px 14px 12px; }}
        QPushButton#nav {{ text-align: left; border: none; border-radius: 8px; padding: 8px 7px;
                           background: transparent; color: {panel.muted}; font-weight: 500; }}
        QPushButton#nav:hover, QPushButton#nav:focus {{ background: {hover}; color: {ink}; }}
        QPushButton#nav:checked {{ background: {soft}; color: {accent}; font-weight: bold; }}
        QWidget#page QLabel, QWidget#page QCheckBox {{ color: {ink}; font-size: 14px; }}
        QWidget#page QLabel#heading {{ font-size: 24px; font-weight: bold; }}
        QWidget#page QLabel#hint {{ color: {panel.muted}; }}
        QWidget#page QLabel#section {{ font-size: 16px; font-weight: bold; }}
        QWidget#page QLabel#caption {{ color: {panel.muted}; font-size: 13px; font-weight: bold; padding: 14px 20px 6px 20px; }}
        QWidget#panelBox, QTabWidget::pane {{
            background: {surface}; border: 1px solid {edge}; border-radius: 14px;
        }}
        QTabWidget#inner::pane {{ background: transparent; border: none; }}
        QTabBar::tab {{
            color: {panel.muted}; padding: 8px 14px; margin: 0 4px 10px 0;
            border: 1px solid transparent; border-radius: 8px; font-weight: 500;
        }}
        QTabBar::tab:hover {{ background: {hover}; color: {ink}; }}
        QTabBar::tab:selected {{ background: {soft}; color: {accent}; border-color: {accent}; font-weight: bold; }}
        QTabBar::tab {{ font-size: 14px; }}
        QTabWidget#inner QTabBar::tab {{ padding: 6px 12px; margin: 12px 4px 4px 0; }}
        QTabWidget#inner QTabBar::tab:selected {{ background: {soft}; color: {accent}; border-color: {soft}; }}
        QPushButton {{
            background: {surface}; color: {ink}; border: 1px solid {line};
            border-radius: 9px; padding: 9px 14px; font-weight: 500;
        }}
        QPushButton:hover, QPushButton:focus {{ border-color: {accent}; }}
        QPushButton:pressed {{ background: {hover}; }}
        QPushButton:disabled {{ background: {canvas}; color: {panel.muted}; border-color: {edge}; }}
        QPushButton#danger:enabled {{ color: {panel.bad}; }}
        QPushButton#danger:hover {{ border-color: {panel.bad}; }}
        QComboBox, QTimeEdit, QWidget#page QLabel#rate {{
            color: {ink}; background: {surface}; border: 1px solid {line};
            border-radius: 9px; padding: 6px 12px;
        }}
        QComboBox:focus {{ border-color: {accent}; }}
        QListWidget, QTableWidget, QPlainTextEdit {{
            background: {surface}; color: {ink}; border: 1px solid {edge};
            border-radius: 12px; padding: 6px; selection-background-color: {fill};
            selection-color: white; gridline-color: {edge}; font-size: 14px;
        }}
        QListWidget::item {{ padding: 6px; }}
        QHeaderView::section {{ background: {surface}; color: {panel.muted}; border: none;
                                border-bottom: 1px solid {edge}; padding: 8px; font-weight: bold; font-size: 13px; }}
        QProgressBar {{ border: none; border-radius: 4px; background: {hover};
                        text-align: center; color: {ink}; min-height: 18px; }}
        QProgressBar::chunk {{ background: {fill}; border-radius: 4px; }}

        QPushButton#row {{ background: transparent; border: none; border-top: 1px solid {edge};
                           border-radius: 0; padding: 0; }}
        QPushButton#row:hover, QPushButton#row:focus {{ background: {hover}; }}
        QPushButton#action {{ text-align: left; padding: 0 10px; }}
        QPushButton#action:hover, QPushButton#action:focus {{ background: {soft}; border-color: {accent}; }}
        QWidget#page QLabel#field {{ font-size: 14px; font-weight: bold; }}
        QPushButton#action QLabel#hint {{ font-size: 13px; }}
        QComboBox:disabled, QTimeEdit:disabled {{ color: {panel.muted}; background: {canvas}; }}
        QTimeEdit:focus, QCheckBox:focus {{ outline: 1px solid {accent}; }}
        QPushButton#fold {{ text-align: left; border: none; background: transparent; padding: 4px 0; font-weight: bold; }}
        QPushButton#disclosure {{
            text-align: left; background: {canvas}; color: {ink}; font-weight: bold;
            padding: 9px 12px; border-radius: 7px; border: 1px solid {edge};
        }}
        QPushButton#disclosure:checked {{ background: {soft}; color: {accent}; }}
        QPushButton#disclosure:hover, QPushButton#disclosure:focus {{ border-color: {accent}; }}
        QTableWidget {{ alternate-background-color: {canvas}; }}
        QTableWidget::item {{ padding: 2px 4px; }}
        QTableWidget::item:selected {{ background: {fill}; color: white; }}
        QDialog {{ background: {surface}; }}
        QDialog QLabel {{ color: {ink}; font-size: 14px; }}
        QDialog QLabel#hint, QDialog QLabel#fieldCaption {{ color: {panel.muted}; }}
        QDialog QLabel#fieldCaption {{ font-size: 13px; }}
        QDialog QLabel#statValue {{ font-size: 16px; font-weight: bold; }}
        QDialog QLineEdit#value {{ background: {canvas}; color: {ink}; border: 1px solid {edge}; border-radius: 8px;
                                   padding: 5px 8px; font-size: 14px; }}
        QWidget#statBox {{ background: {canvas}; border: 1px solid {edge}; border-radius: 10px; }}
        QDialog QLabel#badge, QDialog QLabel#badgeWarn, QDialog QLabel#badgeOk {{ border-radius: 6px; padding: 3px 8px; font-weight: bold; }}
        QDialog QLabel#badge {{ background: {panel.soft[panel.bad]}; color: {panel.bad}; }}
        QDialog QLabel#badgeWarn {{ background: {"#3a2112" if dark else "#fff1e8"}; color: {panel.warn}; }}
        QDialog QLabel#badgeOk {{ background: {panel.soft[panel.good]}; color: {panel.good}; }}
        QPushButton#primary {{ background: {fill}; color: white; border: none; padding: 11px 18px;
                               border-radius: 9px; font-weight: bold; }}
        QPushButton#primary:hover, QPushButton#primary:focus {{ background: {"#3d6ee6" if dark else "#1e40af"}; }}
        QPushButton#primary:disabled {{ background: {line}; color: {panel.muted}; }}
    """)
