#!/bin/bash
set -euo pipefail
src=$(cd "$(dirname "$0")/.." && pwd)
out=$(realpath -m "${1:?Podaj katalog wynikowy}")
version=0.2.1
mkdir -p "$out"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
bash "$src/packaging/stage.sh" "$tmp/deb"
mkdir "$tmp/deb/DEBIAN"
cat > "$tmp/deb/DEBIAN/control" <<CONTROL
Package: clamav-panel
Version: $version
Architecture: all
Maintainer: ClamAV Panel <clamav-panel@users.invalid>
Section: utils
Priority: optional
Depends: python3 (>= 3.10), python3-pyqt6, python3-pyqt6.qtsvg, clamav, bash, coreutils, util-linux, findutils, grep
Suggests: clamav-daemon, clamav-freshclam, pkexec, qt6-wayland
Description: Linux Defender Security Center
 Scanning, quarantine and protection status monitoring.
CONTROL
dpkg-deb --root-owner-group --build "$tmp/deb" "$out/clamav-panel_${version}_all.deb"
mkdir -p "$tmp/rpm/"{BUILD,BUILDROOT,RPMS,SOURCES,SPECS,SRPMS}
mkdir "$tmp/clamav-panel-$version"
cp -a "$src"/{clamav-panel,clamav-panel.desktop,install.sh,LICENSE,README.md,panel_ui,experimental,packaging,docs} "$tmp/clamav-panel-$version/"
tar -C "$tmp" -czf "$tmp/rpm/SOURCES/clamav-panel-$version.tar.gz" "clamav-panel-$version"
rpmbuild --define "_tmppath $tmp" --define "_topdir $tmp/rpm" -bb "$src/packaging/clamav-panel.spec"
find "$tmp/rpm/RPMS" -name '*.rpm' -exec cp -t "$out" {} +
