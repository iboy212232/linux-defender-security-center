Name:           clamav-panel
Version:        0.1.1
Release:        1%{?dist}
Summary:        Graficzny panel bezpieczeństwa ClamAV
License:        LicenseRef-Undeclared
BuildArch:      noarch
Source0:        %{name}-%{version}.tar.gz
Requires:       python3 >= 3.10
Requires:       python3-pyqt6
Requires:       clamav
Requires:       bash
Requires:       coreutils
Requires:       util-linux
Requires:       findutils
Requires:       grep
Suggests:       clamav-server
Suggests:       clamav-update
Suggests:       polkit
Suggests:       qt6-qtwayland

%description
Panel graficzny do skanowania ClamAV i monitorowania stanu ochrony.

%prep
%setup -q

%build

%install
bash packaging/stage.sh "%{buildroot}"

%files
/usr/bin/clamav-panel
/usr/lib/clamav-panel
/usr/share/applications/clamav-panel.desktop
%doc /usr/share/doc/clamav-panel/README.md
