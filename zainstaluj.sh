#!/bin/bash
# Instalacja panelu na koncie użytkownika, niezależna od katalogu roboczego. Bez roota.
#
#   ./zainstaluj.sh [install]     kopia do ~/.local/lib/clamav-panel/<wersja>, przełączenie „current”
#   ./zainstaluj.sh rollback      powrót do poprzedniej wersji („previous”)
#   ./zainstaluj.sh status        wersje i kontrola sum kontrolnych bieżącej kopii
#   ./zainstaluj.sh autostart on|off   trwała jednostka monitora użytkownika (domyślnie wyłączona)
#
# Historia, ustawienia, decyzje i kwarantanna (~/.local/share, ~/.local/state, ~/.cache, ~/.config/clamav-panel)
# nie są dotykane.
set -euo pipefail
umask 077

SRC=$(cd "$(dirname "$0")" && pwd)
LIB="$HOME/.local/lib/clamav-panel"
BIN="$HOME/.local/bin/clamav-panel"
APP="$HOME/.local/share/applications/clamav-panel.desktop"
UNIT=clamav-panel-monitor.service
UNIT_FILE="$HOME/.config/systemd/user/$UNIT"
UNIT_LINK="$HOME/.config/systemd/user/default.target.wants/$UNIT"
# Zmiana zapisana na dysku, ale niepotwierdzona przez daemon-reload (on|off). Czyta go też panel.
PENDING="$HOME/.config/clamav-panel/autostart-pending"
SYSTEMCTL=${SYSTEMCTL:-systemctl}
FILES=(clamav-panel clamav-panel.desktop zainstaluj.sh)

die() { echo "zainstaluj.sh: $*" >&2; exit 1; }

switch() {  # atomowa podmiana dowiązania $2 na cel $1
    ln -sfn "$1" "$LIB/.$2.new"
    mv -T "$LIB/.$2.new" "$LIB/$2"
}

in_use() {  # czy któryś proces użytkownika pracuje w katalogu wersji (np. działający monitor)
    local dir
    for dir in /proc/[0-9]*/cwd; do
        [ "$(readlink "$dir" 2>/dev/null)" = "$1" ] && return 0
    done
    return 1
}

install() {
    [ -f "$SRC/clamav-panel" ] && [ -f "$SRC/experimental/runner.py" ] || die "brak plików panelu w $SRC"
    mkdir -p "$LIB" "$(dirname "$BIN")" "$(dirname "$APP")"
    local tmp version
    tmp=$(mktemp -d "$LIB/.new-XXXXXX")
    trap 'rm -rf "$tmp"' EXIT
    cp -- "${FILES[@]/#/$SRC/}" "$tmp/"
    mkdir "$tmp/experimental" "$tmp/panel_ui"
    cp -- "$SRC"/panel_ui/*.py "$tmp/panel_ui/"
    cp -- "$SRC"/experimental/*.py "$tmp/experimental/"
    chmod 0755 "$tmp/clamav-panel"
    (cd "$tmp" && find . -type f ! -name MANIFEST -print0 | sort -z | xargs -0 sha256sum > MANIFEST)
    local hash same
    hash=$(sha256sum "$tmp/MANIFEST" | cut -c1-12)
    same=$(cd "$LIB" && ls -d -- *-"$hash" 2>/dev/null | head -n1 || true)
    if [ -n "$same" ]; then
        # Ta sama treść jest już zainstalowana: tylko przełączenie.
        version=$same
        rm -rf "$tmp"
    else
        version=$(date +%Y%m%d-%H%M%S)-$hash
        chmod -R go-w "$tmp"
        chmod 0755 "$tmp" "$tmp/experimental" "$tmp/panel_ui"
        mv -T "$tmp" "$LIB/$version"
    fi
    trap - EXIT
    if [ "$(readlink "$LIB/current" 2>/dev/null)" = "$version" ]; then
        echo "Wersja $version jest już bieżąca"
        return
    fi
    if [ -L "$LIB/current" ]; then
        switch "$(readlink "$LIB/current")" previous
    fi
    switch "$version" current
    # argv[0] "clamav-panel": menedżery zadań dopasowują proces do .desktop po pierwszym słowie wiersza poleceń
    printf '#!/bin/bash\nexec -a clamav-panel python3 "%s/current/clamav-panel" "$@"\n' "$LIB" > "$BIN.new"
    chmod 0755 "$BIN.new"
    mv -T "$BIN.new" "$BIN"
    sed "s|^Exec=.*|Exec=\"$BIN\"|" "$SRC/clamav-panel.desktop" > "$APP.new"
    mv -T "$APP.new" "$APP"
    prune
    echo "Zainstalowano $version"
}

prune() {  # zostają: current, previous i wersje, w których coś pracuje
    local keep_c keep_p dir
    keep_c=$(readlink "$LIB/current" 2>/dev/null || true)
    keep_p=$(readlink "$LIB/previous" 2>/dev/null || true)
    for dir in "$LIB"/*/; do
        dir=${dir%/}
        case "$(basename "$dir")" in "$keep_c"|"$keep_p"|current|previous) continue ;; esac
        in_use "$dir" || rm -rf -- "$dir"
    done
}

rollback() {
    [ -L "$LIB/previous" ] || die "brak poprzedniej wersji"
    local cur prev
    cur=$(readlink "$LIB/current")
    prev=$(readlink "$LIB/previous")
    [ -d "$LIB/$prev" ] || die "brak katalogu poprzedniej wersji"
    switch "$prev" current
    switch "$cur" previous
    echo "Przywrócono $prev (poprzednia: $cur). Działający monitor korzysta z wersji, w której go uruchomiono."
}

status() {
    [ -L "$LIB/current" ] || die "panel nie jest zainstalowany"
    echo "current: $(readlink "$LIB/current")"
    echo "previous: $(readlink "$LIB/previous" 2>/dev/null || echo brak)"
    (cd "$LIB/current" && sha256sum --quiet -c MANIFEST) || die "sumy kontrolne niezgodne: zainstaluj ponownie albo wycofaj"
    echo "sumy kontrolne: zgodne"
    if [ -f "$PENDING" ]; then
        echo "autostart: oczekuje na przeładowanie systemd ($(cat "$PENDING")), ponów: ./zainstaluj.sh autostart $(cat "$PENDING")"
    fi
    if [ -f "$UNIT_FILE" ] && [ -L "$UNIT_LINK" ] && [ "$UNIT_LINK" -ef "$UNIT_FILE" ]; then
        echo "autostart: enabled"
    elif [ -e "$UNIT_LINK" ] || [ -L "$UNIT_LINK" ]; then
        echo "autostart: błędne dowiązanie $UNIT_LINK"
    elif [ -f "$UNIT_FILE" ]; then
        echo "autostart: disabled"
    else
        echo "autostart: brak"
    fi
}

reload() {  # zmiana na dysku obowiązuje dopiero po potwierdzeniu przez systemd
    "$SYSTEMCTL" --user daemon-reload ||
        die "zapisano na dysku, ale systemd nie potwierdził przeładowania (daemon-reload). Ponów: ./zainstaluj.sh autostart $1"
    rm -f -- "$PENDING"
}

autostart() {
    # Jednostka tymczasowa przesłania trwałą w systemctl enable/disable i is-enabled.
    # Zarządzamy bezpośrednio jedynym dowiązaniem z WantedBy=default.target.
    if [ -e "$UNIT_LINK" ] || [ -L "$UNIT_LINK" ]; then
        case "$(readlink "$UNIT_LINK" || true)" in
            "../$UNIT"|"$UNIT_FILE") ;;
            *) die "konflikt autostartu, pozostawiam bez zmian: $UNIT_LINK" ;;
        esac
    fi
    case "${1:-}" in
    on)
        [ -L "$LIB/current" ] || die "najpierw ./zainstaluj.sh install"
        mkdir -p "$(dirname "$UNIT_LINK")" "$(dirname "$PENDING")"
        echo on > "$PENDING"
        # Te same limity co uruchomienie z panelu. Bez --quarantine: kwarantanna wyłączona.
        cat > "$UNIT_FILE.new" <<EOF
[Unit]
Description=Monitor zapisów ClamAV w /home (panel bezpieczeństwa)

[Service]
WorkingDirectory=%h/.local/lib/clamav-panel/current
ExecStart=/usr/bin/python3 -B -m experimental.runner --bind $UNIT
Nice=10
CPUQuota=50%
IOSchedulingClass=idle
MemoryMax=1G
TimeoutStopSec=15s

[Install]
WantedBy=default.target
EOF
        mv -T "$UNIT_FILE.new" "$UNIT_FILE"
        if [ ! -L "$UNIT_LINK" ]; then
            ln -sT "../$UNIT" "$UNIT_LINK"
        fi
        reload on
        if [ "$("$SYSTEMCTL" --user show -p Transient --value "$UNIT" 2>/dev/null)" = yes ]; then
            echo "Monitor uruchomiony z panelu nadal działa. Autostart obowiązuje od następnego logowania."
        fi
        echo "Autostart monitora włączony (bez kwarantanny)." ;;
    off)
        if [ -f "$UNIT_FILE" ] || [ -L "$UNIT_LINK" ] || [ -f "$PENDING" ]; then
            mkdir -p "$(dirname "$PENDING")"
            echo off > "$PENDING"
            if [ -L "$UNIT_LINK" ]; then unlink "$UNIT_LINK"; fi
            rm -f -- "$UNIT_FILE"
            reload off
        fi
        echo "Autostart monitora wyłączony. Działający monitor nie został zatrzymany." ;;
    *) die "użycie: autostart on|off" ;;
    esac
}

case "${1:-install}" in
install) install ;;
rollback) rollback ;;
status) status ;;
autostart) autostart "${2:-}" ;;
*) die "nieznane polecenie: $1" ;;
esac
