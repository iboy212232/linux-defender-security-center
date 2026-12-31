"""Skrypty administracyjne uruchamiane przez pkexec."""
# Włączenie skanu wielowątkowego: tylko Twój użytkownik (ACL) i root łączą się z gniazdem clamd, tryb 660
# zamiast 666 (po każdym starcie silnika). To nowy plik w systemd – cofnięcie = usunięcie pliku.
ENABLE_MT = r'''
set -e
case "$1" in ""|*[!a-z0-9_-]*) exit 2;; esac
d=${CLAM_DROPIN:-/etc/systemd/system/clamd@scan.service.d}
bk=${CLAM_BK:-/etc/clamd.d/backups}
mkdir -p "$d" "$bk"
exec 9>"$bk/.panel.lock"
flock -n 9 || exit 2
file="$d/10-panel-socket.conf"
[ ! -L "$file" ] || exit 2
backup=$(mktemp -d "$bk/socket.XXXXXXXX")
if [ -e "$file" ]; then cp -p "$file" "$backup/original"; fi
tmp=$(mktemp "$d/.panel.XXXXXXXX")
trap 'rm -f -- "$tmp"' EXIT
printf '[Service]\nExecStartPost=-/usr/bin/setfacl -m u:%s:x /run/clamd.scan\nExecStartPost=-/usr/bin/chmod 660 /run/clamd.scan/clamd.sock\nExecStartPost=-/usr/bin/setfacl -m u:%s:rw /run/clamd.scan/clamd.sock\n' "$1" "$1" > "$tmp"
chmod 644 "$tmp"
mv -f "$tmp" "$file"
if systemctl daemon-reload && systemctl restart clamd@scan; then exit 0; fi
if [ -f "$backup/original" ]; then
  cp -p "$backup/original" "$file"
else
  rm -f -- "$file"
fi
systemctl daemon-reload && systemctl restart clamd@scan || echo "Sprawdź stan silnika po wycofaniu." >&2
echo "Cofnięto zmianę ustawień gniazda." >&2
exit 1
'''

# Przywrócenie z kwarantanny: skrót pliku trafia na listę dozwolonych (.fp, tylko ten jeden plik, w całym systemie),
# clamd przeładowuje bazy (bez restartu usług), dopiero potem plik wraca na miejsce. OnAccessExcludePath nie pomaga:
# clamonacc w trybie OnAccessMountPath go ignoruje. Cofnięcie: usuń linię z panel-allow.fp i `clamdscan --reload`.
# $1 = miejsce docelowe (z dziennika – niezaufane), $2 = plik w kwarantannie, $3 = uid użytkownika.
RESTORE = r'''
set -e
dst=$1; src=$2; uid=$3
case "$dst$src" in *$'\n'*) exit 2;; esac
case "$src" in /var/quarantine/*/*|*..*|"") exit 2;; /var/quarantine/*) ;; *) exit 2;; esac
case "$uid" in ""|*[!0-9]*) exit 2;; esac
case "$dst" in /*) ;; *) exit 2;; esac
[ -f "$src" ] && [ ! -L "$src" ] && [ "$(basename -- "$dst")" = "$(basename -- "$src")" ] || exit 2
gid=$(getent passwd "$uid" | cut -d: -f4); [ -n "$gid" ] || exit 2
FP=/var/lib/clamav/panel-allow.fp
h=$(sha256sum -- "$src" | cut -d' ' -f1); sz=$(stat -c %s -- "$src")
exec 9>/run/clamav-panel-restore.lock
flock -w 5 9 || { echo "Trwa inne przywracanie." >&2; exit 1; }
reload() { clamdscan --reload --config-file=/etc/clamd.d/scan.conf > /dev/null; }
rollback() {
  if [ "$previous" = missing ]; then
    rm -f -- "$FP"
  else
    truncate -s "$previous" "$FP"
  fi
  reload || echo "Nie udało się przeładować bazy po cofnięciu wyjątku." >&2
}
if ! grep -qs "^$h:$sz:" "$FP"; then
  previous=missing
  if [ -e "$FP" ]; then previous=$(stat -c %s -- "$FP"); fi
  trap rollback EXIT
  trap 'exit 1' HUP INT TERM
  printf '%s:%s:panel-przywrocony\n' "$h" "$sz" >> "$FP"
fi
chmod 644 "$FP"
reload
ok=; for i in $(seq 30); do
  sleep 2
  if clamdscan --fdpass --no-summary --config-file=/etc/clamd.d/scan.conf "$src" > /dev/null 2>&1; then ok=1; break; fi
done
[ -n "$ok" ] || { echo "clamd nie przeładował listy w 60 s – plik zostaje w kwarantannie." >&2; exit 1; }
# zapis z uprawnieniami użytkownika (nie roota): podmienione dowiązania nie dadzą nic ponad to, co i tak może;
# noclobber = nie nadpisze istniejącego pliku
setpriv --reuid="$uid" --regid="$gid" --clear-groups sh -c 'umask 077; set -C; cat > "$1"' _ "$dst" < "$src" \
  || { echo "Nie udało się zapisać pliku na dawnym miejscu (istnieje już lub brak uprawnień)." >&2; exit 2; }
trap - EXIT HUP INT TERM
rm -f -- "$src"
'''

# Zmiana konfiguracji (uruchamiana jako root przez pkexec = hasło). Zawsze robi kopię przed zmianą;
# jeśli po restarcie usługi nie wstaną, sama wraca do poprzedniej wersji.
APPLY = r'''
set -e
CONF=${CLAM_CONF:-/etc/clamd.d/scan.conf}; BK=${CLAM_BK:-/etc/clamd.d/backups}
mode=$1; arg=$2
case "$arg" in *$'\n'*) echo "Niedozwolony znak w ścieżce." >&2; exit 2;; esac
if [ "$mode" = rollback ]; then
  case "$arg" in scan.conf.*) ;; *) exit 2;; esac
  case "$arg" in */*|*..*) exit 2;; esac
  [ -f "$BK/$arg" ] || { echo "Brak takiej kopii." >&2; exit 2; }
fi
mkdir -p "$BK"
exec 9>"$BK/.panel.lock"
flock -n 9 || { echo "Trwa inna zmiana konfiguracji." >&2; exit 2; }
cur=$(mktemp); new=
trap 'rm -f -- "$cur" "$new"' EXIT
new=$(mktemp)
cat "$CONF" > "$cur"
case "$mode" in
  threads)
    case "$arg" in 2|4|6|8|10|14) ;; *) exit 2;; esac
    # Zachowaj pierwotny limit ochrony w tle także przy kilku zmianach profilu.
    awk -v n="$arg" '
      /^# clamav-panel: poprzedni / { sub(/^# clamav-panel: poprzedni /, "") }
      /^# clamav-panel: limit$/ { managed=1; next }
      managed { managed=0; if ($1 == "OnAccessMaxThreads") next }
      $1 == "Include" { exit 2 }
      $1 == "MaxThreads" { next }
      $1 == "OnAccessMaxThreads" {
        if (++count > 1 || $2 !~ /^[0-9]+$/) exit 2
        original=$0
        access=$2
        next
      }
      { print }
      END {
        print "MaxThreads " n
        if (!count) access=5
        if (access >= n) {
          if (count) print "# clamav-panel: poprzedni " original
          print "# clamav-panel: limit"
          print "OnAccessMaxThreads " (n-1)
        } else if (count) print original
      }
    ' "$cur" > "$new" || { echo "Sprawdź Include i OnAccessMaxThreads w scan.conf." >&2; exit 2; }
    ;;
  add) cp "$CONF" "$new"; printf '# clamav-panel: manual OnAccessExcludePath %s\n' "$arg" >> "$new";;
  del) grep -vxF -e "OnAccessExcludePath $arg" -e "# clamav-panel: manual OnAccessExcludePath $arg" "$CONF" > "$new" || [ "$?" = 1 ];;
  rollback) cp "$BK/$arg" "$new";;
  alerts)
    # Przekroczenie limitów jako Heuristics.Limits.Exceeded zamiast cichego „OK”.
    case "$arg" in on|off) ;; *) exit 2;; esac
    awk -v on="$arg" '$1 == "Include" { exit 2 } $1 == "AlertExceedsMax" { next }
         /^# clamav-panel: limity jako brak werdyktu$/ { next } { print }
         END { if (on == "on") { print "# clamav-panel: limity jako brak werdyktu"; print "AlertExceedsMax yes" } }' \
      "$cur" > "$new" || { echo "Sprawdź Include w scan.conf." >&2; exit 2; }
    ;;
  *) exit 2;;
esac
# Ochrona w tle blokuje i przenosi (--move) wykrycia: z AlertExceedsMax trafiałby tam każdy duży plik.
if grep -Eqi '^[[:space:]]*AlertExceedsMax[[:space:]]+(yes|true|1)' "$new" &&
   { systemctl is-active --quiet clamav-clamonacc || systemctl is-enabled --quiet clamav-clamonacc; }; then
  echo "AlertExceedsMax nie może działać razem z ochroną w tle (blokowałaby i przenosiła duże pliki)." >&2
  exit 2
fi
restart_checked() {
  systemctl restart clamd@scan || return 1
  clamdscan --config-file="$CONF" --ping=5:1 >/dev/null || return 1
  systemctl is-active --quiet clamd@scan || return 1
  # try-restart nigdy nie uruchamia zatrzymanego monitora.
  if systemctl is-active --quiet clamav-clamonacc; then
    systemctl try-restart clamav-clamonacc || return 1
    systemctl is-active --quiet clamav-clamonacc || return 1
  fi
}
if [ "$mode" = threads ]; then
  if pgrep -x clamdscan >/dev/null; then
    echo "Trwa skan clamdscan. Zmień profil po zakończeniu skanu." >&2
    exit 2
  else
    [ "$?" = 1 ] || { echo "Nie można sprawdzić trwających skanów." >&2; exit 2; }
  fi
fi
install -m 600 -- "$cur" "$BK/scan.conf.$(date +%Y%m%d-%H%M%S-%N)"
if cat "$new" > "$CONF" && restart_checked; then
  ls -1t "$BK" | grep '^scan\.conf\.' | tail -n +31 | while read -r f; do rm -f "$BK/$f"; done
  exit 0
fi
if cat "$cur" > "$CONF" && restart_checked; then
  echo "Zmiana nie powiodła się. Przywrócono poprzednią konfigurację." >&2
else
  echo "Nie udało się potwierdzić przywrócenia ochrony. Sprawdź stan usług ClamAV." >&2
fi
exit 1
'''


# Start lub autostart ochrony w tle: ochrona blokuje i przenosi (--move), więc przy AlertExceedsMax
# trafiałby tam każdy duży plik. Sprawdzenie pod tą samą blokadą, co zmiany konfiguracji.
ONACC_START = r'''
set -e
CONF=${CLAM_CONF:-/etc/clamd.d/scan.conf}; BK=${CLAM_BK:-/etc/clamd.d/backups}
case "$1" in start|enable) ;; *) exit 2;; esac
mkdir -p "$BK"
exec 9>"$BK/.panel.lock"
flock -n 9 || { echo "Trwa zmiana konfiguracji." >&2; exit 2; }
if grep -Eqi '^[[:space:]]*AlertExceedsMax[[:space:]]+(yes|true|1)' "$CONF"; then
  echo "Najpierw wyłącz AlertExceedsMax: ochrona w tle blokowałaby i przenosiła duże pliki." >&2
  exit 2
fi
systemctl "$1" clamav-clamonacc
'''


# Reguły OpenSnitch są 0600 root:root – czytamy i zmieniamy je jednym wywołaniem pkexec (jedno hasło na akcję).
# Daemon sam wczytuje zmiany w katalogu. Zawsze zwraca aktualną listę jako JSON.
RULES = r'''
import glob, json, os, sys
d = "/etc/opensnitchd/rules/"
mode, name = (sys.argv[1:3] + [""])[:2]
if mode != "list":
    f = d + os.path.basename(name)
    if not (f.endswith(".json") and os.path.isfile(f)):
        sys.exit(2)
    if mode == "delete":
        os.remove(f)
    else:
        r = json.load(open(f))
        r["enabled"] = not r.get("enabled", True)
        json.dump(r, open(f + ".tmp", "w"), indent=2)
        os.chmod(f + ".tmp", 0o600)
        os.replace(f + ".tmp", f)
out = []
for f in sorted(glob.glob(d + "*.json")):
    try:
        r = json.load(open(f))
    except ValueError:
        continue
    out.append([os.path.basename(f), r.get("name", ""), r.get("action", ""), r.get("enabled", True),
                str(r.get("operator", {}).get("data", ""))[:80]])
print(json.dumps(out))
'''
