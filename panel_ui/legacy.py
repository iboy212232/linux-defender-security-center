"""Read older Polish settings and scan history without modifying user data."""

TEXT = {
    "Zakończono": "Completed", "Anulowano": "Cancelled", "Błąd": "Error",
    "Niepełny": "Incomplete", "Wykrycia": "Detections", "Bez werdyktu": "No verdict",
    "Brak plików": "No files", "Ręczny": "Manual", "Adaptacyjny": "Adaptive",
    "Tryb gry": "Game mode", "Oszczędny": "Power saving", "Zrównoważony": "Balanced",
    "Wydajny": "High performance", "Maksymalny": "Maximum", "Automatyczny": "Automatic",
    "Gniazdo Unix": "Unix socket", "Katalog domowy": "Home directory",
    "Pełny skan systemu": "Full system scan", "Skan zmian": "Changes scan",
    "Wybrany folder": "Selected folder", "skan USB": "USB scan",
    "skan zmian": "changes scan", "skan katalogu domowego": "home directory scan",
    "pełny skan": "full scan", "skan folderu": "Folder scan",
    "przeciągnięte pliki i foldery": "Dropped files and folders",
    "skan z wiersza poleceń": "Command-line scan",
}


def legacy_text(value):
    if not isinstance(value, str):
        return value
    if value.startswith("Plan • "):
        return "Plan • " + TEXT.get(value[7:], value[7:])
    return TEXT.get(value, value)


def read_report(raw):
    import json
    report = json.loads(raw)
    for field in ("status", "label", "profile"):
        if field in report:
            report[field] = legacy_text(report[field])
    return report
