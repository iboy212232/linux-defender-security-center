#!/bin/bash
set -euo pipefail
src=$(cd "$(dirname "$0")/.." && pwd)
dest=${1:?Podaj katalog docelowy}
lib="$dest/usr/lib/clamav-panel"
install -d "$lib/panel_ui" "$lib/experimental" "$dest/usr/bin" "$dest/usr/share/applications" "$dest/usr/share/doc/clamav-panel"
install -m 755 "$src/clamav-panel" "$src/install.sh" "$lib/"
install -m 644 "$src"/panel_ui/*.py "$lib/panel_ui/"
install -m 644 "$src"/experimental/*.py "$lib/experimental/"
: > "$lib/.system-package"
cat > "$dest/usr/bin/clamav-panel" <<'LAUNCH'
#!/bin/sh
exec /usr/bin/python3 -B /usr/lib/clamav-panel/clamav-panel "$@"
LAUNCH
chmod 755 "$dest/usr/bin/clamav-panel"
install -m 644 "$src/clamav-panel.desktop" "$dest/usr/share/applications/clamav-panel.desktop"
install -m 644 "$src/README.md" "$dest/usr/share/doc/clamav-panel/README.md"

install -m 644 "$src/docs/REFERENCE.md" "$dest/usr/share/doc/clamav-panel/REFERENCE.md"

install -d "$dest/usr/share/licenses/clamav-panel"
install -m 644 "$src/LICENSE" "$dest/usr/share/licenses/clamav-panel/LICENSE"
