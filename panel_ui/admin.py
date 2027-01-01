"""Skrypty administracyjne uruchamiane przez pkexec."""
import re

from . import linux


def admin_error(code, message):
    if code == 126:
        return 'Authorization has been canceled.'
    if code == 127:
        return ('Failed to execute the command by pkexec. Check the permissions and whether the polkit agent works in the graphics session according to the used desktop.\n' + message.strip()).strip()
    return message.strip()


def system_script(script):
    # Do skryptu administratora trafiają wyłącznie nazwy z listy lokalnych profili.
    return (script.replace("@DAEMON@", linux.DAEMON).replace("@ONACC@", linux.ONACC)
            .replace("@CONFIG@", linux.CONF).replace("@BACKUPS@", linux.BACKUPS))


# Włączenie skanu wielowątkowego: tylko Twój użytkownik (ACL) i root łączą się z gniazdem clamd, tryb 660
# zamiast 666 (po każdym starcie silnika). To nowy plik w systemd – cofnięcie = usunięcie pliku.
ENABLE_MT = system_script(r'''
set -e
case "$1" in ""|*[!a-z0-9_-]*) exit 2;; esac
d=${CLAM_DROPIN:-/etc/systemd/system/@DAEMON@.service.d}
bk=${CLAM_BK:-@BACKUPS@}
mkdir -p "$d" "$bk"
exec 9>"$bk/.panel.lock"
flock -n 9 || exit 2
file="$d/10-panel-socket.conf"
[ ! -L "$file" ] || exit 2
backup=$(mktemp -d "$bk/socket.XXXXXXXX")
if [ -e "$file" ]; then cp -p "$file" "$backup/original"; fi
tmp=$(mktemp "$d/.panel.XXXXXXXX")
trap 'rm -f -- "$tmp"' EXIT
printf '[Service]\nExecStartPost=-/usr/bin/setfacl -m u:%s:x @SOCKET_DIR@\nExecStartPost=-/usr/bin/chmod 660 @SOCKET@\nExecStartPost=-/usr/bin/setfacl -m u:%s:rw @SOCKET@\n' "$1" "$1" > "$tmp"
chmod 644 "$tmp"
mv -f "$tmp" "$file"
if systemctl daemon-reload && systemctl restart @DAEMON@; then exit 0; fi
if [ -f "$backup/original" ]; then
  cp -p "$backup/original" "$file"
else
  rm -f -- "$file"
fi
systemctl daemon-reload && systemctl restart @DAEMON@ || echo "Check the engine status after rollback." >&2
echo "Socket settings change rolled back." >&2
exit 1
''')

# Do jednostki systemowej nie kopiuj dowolnego tekstu z konfiguracji.
def socket_script(address):
    if address.startswith("/var/run/"):
        address = address[4:]
    if not re.fullmatch(r"/run/(?:clamav|clamd|clamd[.]scan)/[A-Za-z0-9_-]+(?:[.](?:sock|ctl))?", address):
        raise ValueError('Custom Clamd socket. Set up access to it in your system.')
    return ENABLE_MT.replace("@SOCKET_DIR@", address.rsplit("/", 1)[0]).replace("@SOCKET@", address)


# Przywrócenie z kwarantanny: skrót pliku trafia na listę dozwolonych (.fp, tylko ten jeden plik, w całym systemie),
# clamd przeładowuje bazy (bez restartu usług), dopiero potem plik wraca na miejsce. OnAccessExcludePath nie pomaga:
# clamonacc w trybie OnAccessMountPath go ignoruje. Cofnięcie: usuń linię z panel-allow.fp i `clamdscan --reload`.
# $1 = miejsce docelowe (z dziennika – niezaufane), $2 = plik w kwarantannie, $3 = uid użytkownika.
RESTORE = system_script(r'''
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
reload() { clamdscan --reload --config-file=@CONFIG@ > /dev/null; }
rollback() {
  if [ "$previous" = missing ]; then
    rm -f -- "$FP"
  else
    truncate -s "$previous" "$FP"
  fi
  reload || echo "Could not reload the database after reverting the exception." >&2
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
  if clamdscan --fdpass --no-summary --config-file=@CONFIG@ "$src" > /dev/null 2>&1; then ok=1; break; fi
done
[ -n "$ok" ] || { echo "clamd did not reload the list within 60 seconds. The file remains in quarantine." >&2; exit 1; }
# zapis z uprawnieniami użytkownika (nie roota): podmienione dowiązania nie dadzą nic ponad to, co i tak może;
# noclobber = nie nadpisze istniejącego pliku
setpriv --reuid="$uid" --regid="$gid" --clear-groups sh -c 'umask 077; set -C; cat > "$1"' _ "$dst" < "$src" \
  || { echo "Could not restore the file to its original location (it already exists or permission was denied)." >&2; exit 2; }
trap - EXIT HUP INT TERM
rm -f -- "$src"
''')

# Zmiana konfiguracji (uruchamiana jako root przez pkexec = hasło). Zawsze robi kopię przed zmianą;
# jeśli po restarcie usługi nie wstaną, sama wraca do poprzedniej wersji.
APPLY = system_script(r'''
set -e
CONF=${CLAM_CONF:-@CONFIG@}; BK=${CLAM_BK:-@BACKUPS@}
mode=$1; arg=$2
case "$arg" in *$'\n'*) echo "Invalid character in path." >&2; exit 2;; esac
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
    ' "$cur" > "$new" || { echo "Check Include and OnAccessMaxThreads in the clamd configuration." >&2; exit 2; }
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
      "$cur" > "$new" || { echo "Check Include in the clamd configuration." >&2; exit 2; }
    ;;
  *) exit 2;;
esac
# Ochrona w tle blokuje i przenosi (--move) wykrycia: z AlertExceedsMax trafiałby tam każdy duży plik.
if grep -Eqi '^[[:space:]]*AlertExceedsMax[[:space:]]+(yes|true|1)' "$new" &&
   { systemctl is-active --quiet @ONACC@ || systemctl is-enabled --quiet @ONACC@; }; then
  echo "AlertExceedsMax cannot be used with background protection (it would block and move large files)." >&2
  exit 2
fi
restart_checked() {
  systemctl restart @DAEMON@ || return 1
  clamdscan --config-file="$CONF" --ping=5:1 >/dev/null || return 1
  systemctl is-active --quiet @DAEMON@ || return 1
  # try-restart nigdy nie uruchamia zatrzymanego monitora.
  if systemctl is-active --quiet @ONACC@; then
    systemctl try-restart @ONACC@ || return 1
    systemctl is-active --quiet @ONACC@ || return 1
  fi
}
if [ "$mode" = threads ]; then
  if pgrep -x clamdscan >/dev/null; then
    echo "A clamdscan scan is in progress. Change the profile after it finishes." >&2
    exit 2
  else
    [ "$?" = 1 ] || { echo "Could not check for active scans." >&2; exit 2; }
  fi
fi
install -m 600 -- "$cur" "$BK/scan.conf.$(date +%Y%m%d-%H%M%S-%N)"
if cat "$new" > "$CONF" && restart_checked; then
  ls -1t "$BK" | grep '^scan\.conf\.' | tail -n +31 | while read -r f; do rm -f "$BK/$f"; done
  exit 0
fi
if cat "$cur" > "$CONF" && restart_checked; then
  echo "Change failed. The previous configuration was restored." >&2
else
  echo "Could not confirm protection was restored. Check the ClamAV services." >&2
fi
exit 1
''')


# Start lub autostart ochrony w tle: ochrona blokuje i przenosi (--move), więc przy AlertExceedsMax
# trafiałby tam każdy duży plik. Sprawdzenie pod tą samą blokadą, co zmiany konfiguracji.
ONACC_START = system_script(r'''
set -e
CONF=${CLAM_CONF:-@CONFIG@}; BK=${CLAM_BK:-@BACKUPS@}
case "$1" in start|enable) ;; *) exit 2;; esac
[ -r "$CONF" ] || { echo "Brak pliku $CONF." >&2; exit 2; }
mkdir -p "$BK"
exec 9>"$BK/.panel.lock"
flock -n 9 || { echo "Trwa zmiana konfiguracji." >&2; exit 2; }
if grep -Eqi '^[[:space:]]*AlertExceedsMax[[:space:]]+(yes|true|1)' "$CONF"; then
  echo "Disable AlertExceedsMax first. Background protection would block and move large files." >&2
  exit 2
fi
if ! grep -Eqi '^[[:space:]]*(OnAccessIncludePath|OnAccessMountPath)[[:space:]]+[^[:space:]#]' "$CONF"; then
  echo "Set a protected directory in $CONF (OnAccessIncludePath or OnAccessMountPath)." >&2
  exit 2
fi
if ! grep -Eqi '^[[:space:]]*(LocalSocket|TCPSocket)[[:space:]]+[^[:space:]#]' "$CONF"; then
  echo "Brak gniazda silnika. Skonfiguruj LocalSocket w $CONF." >&2
  exit 2
fi
if [ "$1" = start ]; then
  # Część pakietów deklaruje tylko After=, bez Requires=.
  systemctl start @DAEMON@
  systemctl is-active --quiet @DAEMON@ || {
    echo "@DAEMON@ is not running. Check the configuration and signature databases." >&2
    exit 1
  }
  # Sam stan active i nasłuchujące gniazdo nie gwarantują załadowania bazy.
  if ! printf 'ClamAV Panel\n' | timeout 75 clamdscan --config-file="$CONF" --no-summary - >/dev/null; then
    echo "The engine did not finish the test scan. Check clamdscan, database freshness and signatures, and journalctl -u @DAEMON@." >&2
    exit 1
  fi
fi
systemctl "$1" @ONACC@
if [ "$1" = start ]; then
  systemctl is-active --quiet @ONACC@ || {
    echo "The @ONACC@ service is not running. Check journalctl -u @ONACC@." >&2
    exit 1
  }
fi
''')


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
