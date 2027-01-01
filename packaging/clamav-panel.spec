Name:           clamav-panel
Version:        0.2.1
Release:        1%{?dist}
Summary:        Linux Defender Security Center
License:        LicenseRef-MITNC-1.1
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
Graphical ClamAV scanning and security monitoring center.

%prep
%setup -q

%build

%install
bash packaging/stage.sh "%{buildroot}"

%files
/usr/bin/clamav-panel
/usr/lib/clamav-panel
/usr/share/applications/clamav-panel.desktop
%license /usr/share/licenses/clamav-panel/LICENSE
%doc /usr/share/doc/clamav-panel/README.md
%doc /usr/share/doc/clamav-panel/REFERENCE.md
