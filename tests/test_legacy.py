import json

from panel_ui.legacy import read_report


def test_legacy_report_translates_generated_text_only():
    path = "/data/Skan anulowany. • próba 1/3 • OK • Łódź"
    hit = path + ": Example FOUND"
    raw = json.dumps(dict(
        label="Plan • Katalog domowy", engine="Gniazdo Unix", status="Zakończono",
        result="Gotowe w 2 min 25 s. Średnio 86 plików/s. Rozmiar: 1.597 GB. Maks.: 327 plików/s.",
        messages=["Plik zniknął: " + path, "DIAG kod=2 wyjście=[] pliki od pierwszego bez wyniku (0): []"],
        detections=[hit], roots=[path], changed_details=[path + " • próba 2/3 • OK"],
        retry_details=["Runda 1 • OK • zapisano • " + path],
        omissions=[dict(path=path, reason="Rozmiar 500 B przekracza limit 1 MiB")],
        false_positives=[dict(detection=hit, reason="Moja notatka", sha256="abc")]))
    report = read_report(raw)
    assert report["result"] == "Finished in 2 min 25 s. Average 86 files/s. Size: 1.597 GB. Peak: 327 files/s."
    assert report["label"] == "Schedule • Home directory"
    assert report["engine"] == "Unix socket"
    assert report["messages"] == ["File disappeared: " + path,
                                  "DIAG code=2 output=[] files starting at the first missing result (0): []"]
    assert report["changed_details"] == [path + " • attempt 2/3 • OK"]
    assert report["retry_details"] == ["Round 1 • OK • saved • " + path]
    assert report["omissions"] == [dict(path=path, reason="Size of 500 B exceeds the 1 MiB limit")]
    for field in ("roots", "detections", "false_positives"):
        assert report[field] == json.loads(raw)[field]
    assert read_report(json.dumps(report)) == report


def test_legacy_error_and_retry_reports():
    error = "Skan niepełny (clamdscan, kod 2). /data/Skan anulowany.: OK Rozmiar: 2.123 GB. Maks.: 21 plików/s."
    assert read_report(json.dumps(dict(result=error)))["result"] == (
        "Incomplete scan (clamdscan, exit code 2). /data/Skan anulowany.: OK Size: 2.123 GB. Peak: 21 files/s.")
    retry = "Skan zakończony | 17/17 | OK 17 | wykrycia 0 | bez werdyktu 0 | błędy 0 • Dopasowania OK po SHA-256: 9"
    assert read_report(json.dumps(dict(result=retry)))["result"] == (
        "Scan complete | 17/17 | OK 17 | detections 0 | no verdict 0 | errors 0 • SHA-256 matches: 9")
