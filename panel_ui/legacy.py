"""Read older Polish settings and scan history without modifying user data."""

import json
import re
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


TEXT.update({
    "Gniazdo Unix • osobny clamd": "Unix socket • dedicated clamd",
    "Plik zniknął po utworzeniu listy": "File disappeared after listing",
    "Ścieżka zawiera znak końca wiersza (CR lub LF)": "Path contains a line break (CR or LF)",
    "Wybrana ścieżka jest dowiązaniem symbolicznym": "Selected path is a symbolic link",
    "Wybrana ścieżka objęta wykluczeniem": "Selected path is excluded",
    "Zgodne wiadomości po zmianie metadanych": "Messages match after metadata changes",
})


def legacy_text(value):
    if not isinstance(value, str):
        return value
    if value.startswith("Plan • "):
        return "Schedule • " + TEXT.get(value[7:], value[7:])
    for pattern, replacement in (
        (r"Ponowna analiza (\d+) plików z przekroczonymi limitami", r"Rechecking \1 files that exceeded limits"),
        (r"Weryfikacja dziennika Codex • raport nr (\d+)", r"Codex log review • report #\1"),
        (r"Zweryfikowano w raporcie nr (\d+)\.", r"Verified in report #\1."),
        (r"Rozmiar (\d+) B przekracza limit (\d+) MiB", r"Size of \1 B exceeds the \2 MiB limit"),
        (r"(\d+) zadań, (\d+) s, (\d+) plików, (\d+/\d+) MiB", r"\1 jobs, \2 s, \3 files, \4 MiB"),
        (r"(\d+) zadań, (\d+) s, głębokość (\d+), (\d+) plików, (\d+/\d+) MiB",
         r"\1 jobs, \2 s, depth \3, \4 files, \5 MiB"),
    ):
        match = re.fullmatch(pattern, value)
        if match:
            return match.expand(replacement)
    return TEXT.get(value, value)


# Consume complete generated sentences, never replace words in filenames or notes.
SUMMARY = (
    (r"Gotowe w (\d+) min (\d+) s\. Średnio (\d+) plików/s\.", r"Finished in \1 min \2 s. Average \3 files/s."),
    (r"Skan anulowany\.", "Scan cancelled."),
    (r"Skan niepełny\. Nie udało się sprawdzić wszystkich ścieżek\.", "Incomplete scan. Some paths could not be checked."),
    (r"Brak plików do sprawdzenia\.", "No files to check."),
    (r"Sprawdzono tylko dostępne pliki\.", "Only accessible files were checked."),
    (r"Bez werdyktu, przekroczone limity analizy: (\d+)\.", r"No verdict due to scan limits: \1."),
    (r"Sprawdzono (\d+) z (\d+) plików\.", r"Checked \1 of \2 files."),
    (r"Zmienione pliki, OK po ponowieniu: (\d+) z (\d+)\.", r"Changed files cleared on retry: \1 of \2."),
    (r"Zweryfikowane fałszywe alarmy: (\d+)\.", r"Verified false positives: \1."),
    (r"W tym automatycznie zweryfikowane alarmy AI: (\d+)\.", r"Automatically verified AI alerts: \1."),
    (r"Wśród pominiętych plików zniknęło: (\d+)\.", r"Files that disappeared: \1."),
    (r"Po ponownej analizie OK: (\d+), zapisano w pamięci: (\d+)\.", r"Cleared on retry: \1. Cached: \2."),
    (r"Wśród sprawdzonych dopasowano po SHA-256: (\d+)\.", r"SHA-256 matches: \1."),
    (r"Bez ponownego skanu, niezmienione od czystego wyniku: (\d+)\.", r"Unchanged since a clean scan: \1."),
    (r"Rozmiar: (\d+(?:\.\d+)?) GB\. Maks\.: (\d+) plików/s\.", r"Size: \1 GB. Peak: \2 files/s."),
    (r"Skan zakończony \| (\d+/\d+) \| OK (\d+) \| wykrycia (\d+) \| bez werdyktu (\d+) \| błędy (\d+)",
     r"Scan complete | \1 | OK \2 | detections \3 | no verdict \4 | errors \5"),
    (r"• Dopasowania OK po SHA-256: (\d+)", r"• SHA-256 matches: \1"),
)


def legacy_result(value):
    if not isinstance(value, str):
        return value
    parts = []
    error = re.match(r"Skan niepełny \((clamdscan|clamscan), kod (\d+)\)\. ", value)
    if error:
        parts.append(error.expand(r"Incomplete scan (\1, exit code \2)."))
        value = value[error.end():]
        if value.startswith("Nieznany błąd "):
            parts.append("Unknown error.")
            value = value.removeprefix("Nieznany błąd ")
        elif value.startswith("/") and ": OK " in value:
            path, _, value = value.rpartition(": OK ")
            parts.append(path + ": OK")
    while value:
        for pattern, replacement in SUMMARY:
            match = re.match(pattern + r"(?= |$)", value)
            if match:
                parts.append(match.expand(replacement))
                value = value[match.end():].lstrip()
                break
        else:
            parts.append(value)
            break
    return " ".join(parts)


def legacy_message(value):
    diag = re.fullmatch(r"DIAG kod=(-?\d+) wyjście=(.*) pliki od pierwszego bez wyniku \((\d+)\): (.*)", value)
    if diag:
        return diag.expand(r"DIAG code=\1 output=\2 files starting at the first missing result (\3): \4")
    for old, new in (
        ("Plik zniknął: ", "File disappeared: "),
        ("Przekroczony limit analizy, brak werdyktu. ", "Scan limit exceeded, no verdict. "),
        ("Dopisek OK, wcześniejszy fałszywy alarm • ", "Appended records checked, previous false positive • "),
        ("Automatycznie zweryfikowany fałszywy alarm AI • ", "Automatically verified AI false positive • "),
        ("Nie potwierdzono fałszywego alarmu w dzienniku AI • ", "AI log detection remains unresolved • "),
        ("Zgodne wiadomości AI, kontrola metadanych i dopisków OK • ", "AI messages and appended records verified • "),
        ("Gniazdo: Niepełna odpowiedź clamd. Przechodzę na clamdscan dla reszty tej partii.",
         "Incomplete clamd response. Switching to clamdscan for the rest of this batch."),
        ("Gniazdo: Niepełna odpowiedź clamd. Przechodzę na clamdscan do końca skanu.",
         "Incomplete clamd response. Switching to clamdscan for the rest of this scan."),
    ):
        if value.startswith(old):
            return new + value[len(old):]
    value = re.sub(r": Przekroczony limit analizy, brak werdyktu(?=$|: Heuristics\.[\w.]+$)",
                   ": Scan limit exceeded, no verdict", value)
    return re.sub(r": Plik zmienił się od rozpoczęcia skanu$", ": File changed since the scan started", value)


def read_report(raw):
    report = json.loads(raw)
    for field in ("status", "label", "profile", "engine"):
        if field in report:
            report[field] = legacy_text(report[field])
    if "result" in report:
        report["result"] = legacy_result(report["result"])
    for key in ("omissions", "false_positives"):
        for item in report.get(key) or []:
            if isinstance(item, dict) and "reason" in item:
                item["reason"] = legacy_text(item["reason"])
    if report.get("messages"):
        report["messages"] = [legacy_message(m) for m in report["messages"]]
    if report.get("changed_details"):
        report["changed_details"] = [
            re.sub(r"^(.*) • próba (\d+/\d+) • (OK$|wykrycie$|bez werdyktu(?= • )|nie sprawdzono(?= • ))",
                   lambda m: f"{m[1]} • attempt {m[2]} • " + {"OK": "OK", "wykrycie": "detection",
                       "bez werdyktu": "no verdict", "nie sprawdzono": "not checked"}[m[3]], s)
            for s in report["changed_details"]]
    if report.get("retry_details"):
        report["retry_details"] = [
            re.sub(r"^Runda (\d+) • OK( \(SHA-256\))?( • zapisano)? • ",
                   lambda m: f"Round {m[1]} • OK{m[2] or ''}" + (" • saved" if m[3] else "") + " • ", s)
            for s in report["retry_details"]]
    return report
