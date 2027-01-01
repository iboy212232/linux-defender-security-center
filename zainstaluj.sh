#!/bin/bash
# Instalacja panelu na koncie użytkownika, niezależna od katalogu roboczego. Bez roota.
#
#   ./zainstaluj.sh check         zależności, bez instalowania pakietów
#   ./zainstaluj.sh uninstall     usuń program i autostart, zachowaj dane
#   ./zainstaluj.sh install-deps  uzupełnij zależności po potwierdzeniu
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
# Cytowanie ścieżki w polu Exec zgodne z wpisem autostartu panelu.
desktop_bin=${BIN//\\/\\\\}
desktop_bin=${desktop_bin//\$/\\\$}
desktop_bin=${desktop_bin//\"/\\\"}
desktop_bin=${desktop_bin//\`/\\\`}
desktop_bin=${desktop_bin//\\/\\\\}
desktop_bin=${desktop_bin//%/%%}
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

# Wybierz menedżer dystrybucji nawet wtedy, gdy jest ich zainstalowanych kilka.
detect_manager() {
    local ID="" ID_LIKE="" distro
    if [[ -r /etc/os-release ]]; then
        source /etc/os-release
    elif [[ -r /usr/lib/os-release ]]; then
        source /usr/lib/os-release
    fi
    for distro in "$ID" $ID_LIKE; do
        case "$distro" in
            debian|ubuntu|linuxmint|pop|raspbian) manager=apt-get; install_cmd=(apt-get --no-remove install -y) ;;
            fedora|rhel|centos|rocky|almalinux) manager=dnf; install_cmd=(dnf install -y) ;;
            arch|manjaro|endeavouros) manager=pacman; install_cmd=(pacman -S --needed --noconfirm) ;;
            suse|opensuse*) manager=zypper; install_cmd=(zypper --non-interactive install) ;;
            *) continue ;;
        esac
        return 0
    done
    echo "Nie rozpoznano dystrybucji. Automatyczna instalacja pakietów jest wyłączona." >&2
}

# Jedno narzędzie może wymagać kilku pakietów. Nazwy pochodzą tylko z tej tabeli.
package_for() {
    case "$manager:$1" in
        apt-get:QtWayland) echo qt6-wayland ;;
        zypper:QtWayland) echo libQt6Gui6 ;;
        dnf:QtWayland) echo qt6-qtbase-gui ;;
        pacman:QtWayland) echo qt6-base ;;
        apt-get:PyQt6) echo python3-pyqt6 python3-pyqt6.qtsvg ;;
        apt-get:python3-libs) echo libpython3-stdlib ;;
        apt-get:clamd|apt-get:clamonacc) echo clamav-daemon ;;
        apt-get:clamdscan|apt-get:pkexec) echo "$1" ;;
        apt-get:ionice|apt-get:flock|apt-get:findmnt|apt-get:lsblk) echo util-linux ;;
        apt-get:ss) echo iproute2 ;;
        apt-get:opensnitch-ui) echo python3-opensnitch-ui ;;
        apt-get:getenforce) echo selinux-utils ;;
        pacman:python3|pacman:python3-libs) echo python ;;
        pacman:PyQt6) echo python-pyqt6 qt6-svg ;;
        pacman:checkupdates) echo pacman-contrib ;;
        pacman:fakeroot) echo fakeroot ;;
        pacman:opensnitch-ui) echo opensnitch ;;
        pacman:ss) echo iproute2 ;;
        pacman:getenforce|zypper:opensnitchd|zypper:opensnitch-ui) return 0 ;;
        zypper:PyQt6) echo python3-qt6 ;;
        zypper:python3-libs) echo python3-base ;;
        zypper:pkexec) echo pkexec ;;
        zypper:findmnt|zypper:lsblk) echo util-linux-systemd ;;
        zypper:ss) echo iproute2 ;;
        zypper:getenforce) echo libselinux-tools ;;
        dnf:ionice|dnf:flock|dnf:findmnt) echo util-linux-core ;;
        dnf:clamd) echo clamd ;;
        dnf:ss) echo iproute ;;
        dnf:getenforce) echo libselinux-utils ;;
        dnf:PyQt6) echo python3-pyqt6 ;;
        apt-get:freshclam|dnf:freshclam) echo clamav-freshclam ;;
        *:python3|*:python3-libs|*:grep|*:opensnitch-ui) echo "$1" ;;
        *:clamscan|*:clamdscan|*:clamd|*:clamonacc|*:freshclam) echo clamav ;;
        *:find|*:xargs) echo findutils ;;
        *:ionice|*:flock|*:findmnt|*:setpriv|*:lsblk) echo util-linux ;;
        *:systemctl|*:systemd-run|*:journalctl) echo systemd ;;
        *:awk) echo gawk ;;
        *:pkexec) echo polkit ;;
        *:setfacl) echo acl ;;
        *:firewall-cmd) echo firewalld ;;
        *:opensnitchd) echo opensnitch ;;
        *:smartctl) echo smartmontools ;;
        *:timeout|*:nice|*:sha256sum|*:cat|*:unlink|*:mktemp|*:readlink|*:cp|*:mv|*:ln|*:chmod|*:mkdir|*:rm|*:rmdir|*:date|*:dirname) echo coreutils ;;
    esac
}

offer_packages() {
    local group=$1 cmd pkg answer
    shift
    [[ -n $manager ]] || return 1
    local packages=() names=()
    for cmd in "$@"; do
        read -r -a names <<< "$(package_for "$cmd")"
        if (( ! ${#names[@]} )); then
            echo "Sprawdź ręcznie dostępność narzędzia $cmd." >&2
        fi
        for pkg in "${names[@]}"; do
            [[ " ${packages[*]} " != *" $pkg "* ]] || continue
            if [[ $manager == apt-get && $group == opcjonalne ]] && command -v apt-cache >/dev/null; then
                if ! LC_ALL=C apt-cache policy "$pkg" 2>/dev/null | grep -E 'Candidate: [0-9]' >/dev/null; then
                    echo "Pomijam $pkg. Brak wersji do instalacji w lokalnym indeksie APT." >&2
                    continue
                fi
            fi
            packages+=("$pkg")
        done
    done
    (( ${#packages[@]} )) || return 1
    echo "Pakiety $group ($manager): ${packages[*]}" >&2
    for cmd in "$manager" sudo; do
        if ! command -v "$cmd" >/dev/null; then
            echo "Brak $cmd. Zainstaluj wskazane pakiety ręcznie." >&2
            return 1
        fi
    done
    printf 'Zainstalować je wraz z zależnościami przez sudo %s? [t/N] ' "$manager" >&2
    if ! IFS= read -r answer; then echo >&2; return 1; fi
    case "${answer,,}" in
        t|tak|y|yes) ;;
        *) echo "Pominięto instalację pakietów." >&2; return 1 ;;
    esac
    sudo "${install_cmd[@]}" "${packages[@]}" || die "$manager nie zakończył instalacji. Sprawdź komunikat i ponów ./zainstaluj.sh check"
    hash -r
}

detect_dependencies() {
    local -n missing=$1 optional=$2
    local cmd
    missing=()
    optional=()
    for cmd in python3 clamscan nice ionice sha256sum find sort xargs cat unlink mktemp readlink \
               cp mv ln chmod mkdir rm rmdir grep date dirname; do
        command -v "$cmd" >/dev/null || missing+=("$cmd")
    done
    if command -v python3 >/dev/null; then
        python3 -B -c 'import sys; sys.exit(sys.version_info < (3,10))' || missing+=(python3)
        python3 -B -c 'import sqlite3' 2>/dev/null || missing+=(python3-libs)
        python3 -B -c 'from PyQt6 import QtCore, QtGui, QtWidgets, QtNetwork, QtSvg' 2>/dev/null || missing+=(PyQt6)
    else
        missing+=(python3-libs PyQt6)
    fi
    # W sesji bez XWaylanda brak wtyczki uniemożliwia uruchomienie okna.
    if [[ -n ${WAYLAND_DISPLAY:-} || ${XDG_SESSION_TYPE:-} == wayland || ${QT_QPA_PLATFORM:-} == wayland* ]]; then
        if ! python3 -B -c '
from pathlib import Path
from PyQt6.QtCore import QLibraryInfo, QPluginLoader
plugins = Path(QLibraryInfo.path(QLibraryInfo.LibraryPath.PluginsPath)) / "platforms"
raise SystemExit(not any(QPluginLoader(str(p)).load() for p in plugins.glob("libqwayland*.so")))
' 2>/dev/null; then
            if [[ ${QT_QPA_PLATFORM:-} == wayland || ( -z ${DISPLAY:-} && -z ${QT_QPA_PLATFORM:-} ) ]]; then
                missing+=(QtWayland)
            else
                optional+=(QtWayland)
            fi
        fi
    fi
    if [[ $manager == pacman ]]; then
        for cmd in checkupdates fakeroot; do
            command -v "$cmd" >/dev/null || optional+=("$cmd")
        done
    fi
    if [[ $manager == dnf || -e /sys/fs/selinux/enforce ]] && ! command -v getenforce >/dev/null; then
        optional+=(getenforce)
    fi
    for cmd in clamd clamdscan freshclam clamonacc systemctl systemd-run journalctl \
               pkexec awk timeout setfacl setpriv flock findmnt lsblk firewall-cmd opensnitchd opensnitch-ui \
               ss smartctl; do
        command -v "$cmd" >/dev/null || [[ -x /usr/sbin/$cmd && ! -L /usr/sbin ]] || optional+=("$cmd")
    done
}

check_dependencies() {
    local manager="" install_cmd=()
    detect_manager
    local mode=${1:-check} required_tools=() optional_tools=()
    detect_dependencies required_tools optional_tools
    if (( ${#required_tools[@]} )); then
        echo "Brak wymaganych zależności (Python minimum 3.10): ${required_tools[*]}" >&2
        if [[ $mode != check ]] && offer_packages wymagane "${required_tools[@]}"; then
            detect_dependencies required_tools optional_tools
        fi
    fi
    if (( ${#optional_tools[@]} )); then
        echo "Brak narzędzi opcjonalnych (część funkcji niedostępna): ${optional_tools[*]}" >&2
        if [[ $mode == install-deps ]] && (( ${#required_tools[@]} == 0 )); then
            if offer_packages opcjonalne "${optional_tools[@]}"; then
                detect_dependencies required_tools optional_tools
                if (( ${#optional_tools[@]} )); then
                    echo "Nadal brakuje narzędzi opcjonalnych: ${optional_tools[*]}" >&2
                fi
            fi
        else
            echo "Opcjonalne pakiety możesz doinstalować poleceniem ./zainstaluj.sh install-deps" >&2
        fi
    fi
    if (( ${#required_tools[@]} )); then
        die "brak wymaganych zależności: ${required_tools[*]}. Sprawdź PATH i wersję Pythona lub uruchom ./zainstaluj.sh install-deps"
    fi
    echo "Wymagane zależności są dostępne."
}

# Nazwa wersji zawiera skrót listy plików. Nie podążamy za dowiązaniami katalogów.
managed() {
    local dir=$1 hash
    [[ ${dir##*/} =~ ^[0-9]{8}-[0-9]{6}(-[0-9]+)?-[0-9a-f]{12}$ ]] || return 1
    [[ -d $dir && ! -L $dir && -f $dir/MANIFEST && ! -L $dir/MANIFEST &&
       ! -L $dir/panel_ui && ! -L $dir/experimental ]] || return 1
    hash=$(sha256sum < "$dir/MANIFEST") || return 1
    [[ $dir == *-"${hash:0:12}" ]] &&
        grep -Eq '^[0-9a-f]{64}  \./clamav-panel$' "$dir/MANIFEST" &&
        grep -Eq '^[0-9a-f]{64}  \./zainstaluj\.sh$' "$dir/MANIFEST"
}

valid_version() {
    local dir="$LIB/$1"
    [[ $1 != */* ]] && managed "$dir" && [[ -x $dir/clamav-panel && -x $dir/zainstaluj.sh ]] &&
        (cd "$dir" && sha256sum --quiet --strict -c MANIFEST)
}

# Usuwaj tylko pliki z listy instalatora, nigdy całego drzewa wersji.
remove_version() {
    local dir=$1 sum file
    while read -r sum file; do
        [[ $file =~ ^\./(clamav-panel|clamav-panel\.desktop|zainstaluj\.sh|apps_baseline\.py|baseline\.py|(experimental|panel_ui)/[a-zA-Z0-9_]+\.py)$ ]] || continue
        rm -f -- "$dir/$file"
    done < "$dir/MANIFEST"
    rm -f -- "$dir/MANIFEST"
    rmdir -- "$dir/panel_ui" "$dir/experimental" "$dir" 2>/dev/null || :
    if [[ -d $dir ]]; then echo "Zachowano dodatkowe pliki w $dir" >&2; fi
}

prune() {
    local current previous dir
    current=$(readlink "$LIB/current" || :)
    previous=$(readlink "$LIB/previous" || :)
    for dir in "$LIB"/*; do
        [[ $dir != "$LIB/$current" && $dir != "$LIB/$previous" ]] || continue
        managed "$dir" || continue
        in_use "$dir" || remove_version "$dir"
    done
}

launchers() {
    local tmp line
    tmp=$(mktemp "$BIN.XXXXXX")
    printf '#!/bin/bash\nexec -a clamav-panel python3 -B %q "$@"\n' "$LIB/current/clamav-panel" > "$tmp"
    chmod 0755 "$tmp"
    mv -T "$tmp" "$BIN"
    tmp=$(mktemp "$APP.XXXXXX")
    while IFS= read -r line; do
        if [[ $line == Exec=* ]]; then printf 'Exec="%s"\n' "$desktop_bin"
        else printf '%s\n' "$line"; fi
    done < "$LIB/current/clamav-panel.desktop" > "$tmp"
    mv -T "$tmp" "$APP"
}

install() {
    [[ -f $SRC/clamav-panel && -f $SRC/experimental/runner.py && -f $SRC/experimental/ai_settings.py ]] ||
        die "brak plików panelu w $SRC"
    check_dependencies install
    (cd "$SRC" && python3 -B -c 'import runpy; runpy.run_path("clamav-panel"); from experimental import runner, engine, home') ||
        die "nie można załadować plików panelu i monitora"
    mkdir -p "$LIB" "$(dirname "$BIN")" "$(dirname "$APP")"
    local tmp version="" hash current dir file
    tmp=$(mktemp -d "$LIB/.new-XXXXXX")
    trap 'rm -rf -- "$tmp"' EXIT
    for file in "${FILES[@]}"; do cp -- "$SRC/$file" "$tmp/"; done
    mkdir "$tmp/experimental" "$tmp/panel_ui"
    cp -- "$SRC"/panel_ui/*.py "$tmp/panel_ui/"
    cp -- "$SRC"/experimental/*.py "$tmp/experimental/"
    chmod 0755 "$tmp/clamav-panel" "$tmp/zainstaluj.sh"
    (cd "$tmp" && find . -type f ! -name MANIFEST -print0 | LC_ALL=C sort -z | xargs -0 sha256sum > MANIFEST)
    hash=$(sha256sum < "$tmp/MANIFEST")
    hash=${hash:0:12}
    current=$(readlink "$LIB/current" || :)
    for dir in "$LIB"/*-"$hash"; do
        if valid_version "${dir##*/}" 2>/dev/null; then
            version=${dir##*/}
            break
        fi
    done
    if [[ -n $version ]]; then
        rm -rf -- "$tmp"
    else
        version=$(date +%Y%m%d-%H%M%S)-$hash
        while [[ -e $LIB/$version || -L $LIB/$version ]]; do
            version=$(date +%Y%m%d-%H%M%S)-$RANDOM-$hash
        done
        chmod -R go-w "$tmp"
        mv -T "$tmp" "$LIB/$version"
    fi
    trap - EXIT
    if [[ $current != "$version" ]]; then
        if valid_version "$current" 2>/dev/null; then switch "$current" previous; fi
        switch "$version" current
    fi
    launchers
    prune
    if [[ $current == "$version" ]]; then echo "Wersja $version jest już bieżąca. Odświeżono skróty."
    else echo "Zainstalowano $version"; fi
}

rollback() {
    [ -L "$LIB/previous" ] || die "brak poprzedniej wersji"
    local cur prev
    cur=$(readlink "$LIB/current")
    prev=$(readlink "$LIB/previous")
    valid_version "$prev" || die "poprzednia wersja nie przeszła kontroli"
    switch "$prev" current
    switch "$cur" previous
    mkdir -p "$(dirname "$BIN")" "$(dirname "$APP")"
    launchers
    echo "Przywrócono $prev (poprzednia: $cur). Działający monitor korzysta z wersji, w której go uruchomiono."
}

status() {
    [ -L "$LIB/current" ] || die "panel nie jest zainstalowany"
    echo "current: $(readlink "$LIB/current")"
    echo "previous: $(readlink "$LIB/previous" 2>/dev/null || echo brak)"
    valid_version "$(readlink "$LIB/current")" || die "uszkodzona wersja, ponów instalację lub wycofaj"
    [[ -x $BIN && -f $APP ]] || die "brak skrótów, ponów instalację"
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
        local unit_workdir='%h/.local/lib/clamav-panel/current'
        if [[ -f $SRC/.system-package ]]; then
            [[ $SRC == /usr/lib/clamav-panel ]] || die "nieprawidłowa ścieżka pakietu"
            unit_workdir=$SRC
        else
            [ -L "$LIB/current" ] || die "najpierw ./zainstaluj.sh install"
        fi
        mkdir -p "$(dirname "$UNIT_LINK")" "$(dirname "$PENDING")"
        echo on > "$PENDING"
        # Te same limity co uruchomienie z panelu. Bez --quarantine: kwarantanna wyłączona.
        cat > "$UNIT_FILE.new" <<EOF
[Unit]
Description=Monitor zapisów ClamAV w /home (panel bezpieczeństwa)

[Service]
WorkingDirectory=$unit_workdir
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

uninstall() {
    local dir link target state
    local background="${XDG_CONFIG_HOME:-$HOME/.config}/autostart/clamav-panel-background.desktop"
    state=$("$SYSTEMCTL" --user show -p ActiveState --value "$UNIT" 2>/dev/null || :)
    case "$state" in
        active|activating|deactivating|reloading) die "zatrzymaj monitor użytkownika w panelu i ponów odinstalowanie" ;;
    esac
    for dir in "$LIB"/*; do
        managed "$dir" || continue
        if in_use "$dir"; then die "wersja w użyciu: $dir. Zamknij panel i monitor, przejdź do katalogu projektu i ponów."; fi
    done
    if [[ -e $UNIT_FILE || -L $UNIT_FILE ]]; then
        [[ -f $UNIT_FILE && ! -L $UNIT_FILE ]] &&
            grep -Fxq "ExecStart=/usr/bin/python3 -B -m experimental.runner --bind $UNIT" "$UNIT_FILE" ||
            die "nierozpoznany plik usługi: $UNIT_FILE"
    fi
    autostart off
    if [[ -f $background && ! -L $background ]] &&
       grep -Fxq "Exec=\"$desktop_bin\" --background" "$background"; then
        rm -- "$background"
    fi
    if [[ -f $APP && ! -L $APP ]] && grep -Fxq "Exec=\"$desktop_bin\"" "$APP"; then rm -- "$APP"; fi
    if [[ -f $BIN && ! -L $BIN ]] && grep -Fq 'exec -a clamav-panel python3 ' "$BIN"; then rm -- "$BIN"; fi
    for link in "$LIB/current" "$LIB/previous"; do
        [[ -L $link ]] || continue
        target=$(readlink "$link")
        if [[ $target != */* ]] && managed "$LIB/$target"; then unlink "$link"; fi
    done
    prune
    rmdir "$LIB" 2>/dev/null || :
    if [[ -e $LIB || -e $BIN || -e $APP || -e $background ]]; then
        echo "Pozostawiono dodatkowe lub nierozpoznane pliki. Sprawdź $LIB, $BIN, $APP i $background." >&2
    fi
    echo "Odinstalowano panel. Zachowano historię, ustawienia i kwarantannę. Usługi systemowe pozostały bez zmian."
}

[[ $HOME == /* && $HOME != / ]] || die "nieprawidłowy katalog domowy"
[[ ! -L $LIB ]] || die "katalog wersji jest dowiązaniem: $LIB"
if [[ -f $SRC/.system-package && ${1:-install} != autostart ]]; then
    die "Pakiet systemowy jest zarządzany przez menedżer pakietów. Dostępne: autostart on|off"
fi
case "${1:-install}" in
    check|install-deps) check_dependencies "$1" ;;
    install) install ;;
    rollback) rollback ;;
    status) status ;;
    uninstall) uninstall ;;
    autostart) autostart "${2:-}" ;;
    -h|--help|help) echo "Użycie: ./zainstaluj.sh [check|install-deps|install|status|rollback|autostart on|off|uninstall]" ;;
    *) die "nieznane polecenie: $1" ;;
esac
