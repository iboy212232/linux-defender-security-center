# Linux Defender Security Center

A graphical security center for Linux. It brings ClamAV scans, quarantine, protection status, firewall information and update checks into one desktop application. The panel runs in a graphical session and can optionally stay in the system tray.

See [the detailed reference](docs/REFERENCE.md) for additional configuration and behavior.\n\n## Quick start

For a source installation, unpack the project and run these commands as your normal user.

~~~bash
./zainstaluj.sh check
./zainstaluj.sh install
~~~

The installer checks dependencies and asks before installing missing packages through the distribution's package manager. Start the application from the desktop menu or with ~/.local/bin/clamav-panel.

## System packages

The release includes a DEB for Debian and Ubuntu and an RPM built for Fedora 45. Package availability and security policies vary by distribution. Verify the release's SHA-256 checksums before installing.

~~~bash
sudo apt install ./clamav-panel_0.2.1_all.deb
# Fedora 45
sudo dnf install ./clamav-panel-0.2.1-1.fc45.noarch.rpm
~~~

For Arch Linux, the source archive includes packaging/arch/PKGBUILD. Run makepkg -si in that directory as a normal user. The Arch recipe builds from the local source tree.

Remove a system package with the distribution's package manager. Stop the user monitor and disable its autostart in the panel before removing the package. User settings, history and quarantine are retained. Avoid installing the same application both from a system package and with the user installer.

## Requirements

Python 3.10 or newer, PyQt6 with QtSvg and QtNetwork, Bash, ClamAV's clamscan and standard Linux utilities are required. A local ClamAV signature database is needed for scanning. Additional functionality depends on the available services and tools.

- clamd and clamdscan provide daemon-based scanning. Manual scans can fall back to clamscan.
- systemd user services are used by the user monitor. A graphical polkit agent and pkexec are needed for administrative actions.
- firewalld and OpenSnitch provide the network controls. SELinux or AppArmor status is detected from the system.
- Qt's Wayland platform plugin is needed for a native Wayland session. The application respects QT_QPA_PLATFORM.
- SMART checks require smartctl. SSH activity is read from the system journal when accessible.

The installer supports APT, DNF, Pacman and Zypper. Optional packages are offered separately. Availability depends on enabled repositories. The installer does not add repositories or enable system protection automatically.

## Features

### Overview and protection

The overview shows the latest scan and the state of ClamAV, the firewall, updates, SELinux or AppArmor, disk usage and SSH logins. Missing information is reported separately from a confirmed problem.

The network view lists firewalld services and ports, OpenSnitch rules and listening TCP ports. Changes requiring administrator access use polkit. The panel does not manage UFW.

### Scanning and quarantine

Scan the home directory, the system, a selected folder or files dropped into the window. An incremental scan uses the last successful home or system scan as its reference. Access restrictions, skipped files and analysis limits are reported in the scan results.

The scan view supports pausing and adjusting concurrent tasks when using clamd. Performance profiles and benchmarks are available in Settings → Performance. The Unix socket method passes open file descriptors to clamd. The optional clean-file cache checks file identity and the engine/database version before reusing a result. Disable caching when investigating a suspected compromise.

Quarantine can be viewed and restored from the panel. Restoring a system-quarantined file may add its SHA-256 to ClamAV's allow list and reload the daemon. Review the detection before restoring a file. Permanent deletion cannot be undone.

### Background monitoring and scheduling

The optional user monitor observes new writes under /home. Its default autostart is disabled and it does not automatically quarantine files. The panel can also control the system clamonacc service where configured. System protection requires appropriate ClamAV configuration and kernel support.

A schedule can run daily or weekly while the panel is running. It does not wake the computer. USB detection can prompt for a scan, start one automatically or leave scanning manual. Devices must already be mounted.

### AI log verification

Local verification of known false positives in AI conversation logs is disabled by default. Enable it in the protection settings if desired. The feature checks supported log records and the known signature before suppressing repeated notifications. It does not change ClamAV's verdict or quarantine decisions. Unknown or changed content remains subject to normal checks.

### History and privacy

Scan reports are stored locally under ~/.local/state/clamav-panel. Reports can include file paths and error messages. Review exports before sharing them. Settings and quarantine are stored in the user's configuration and data directories.

## Installer commands

~~~bash
./zainstaluj.sh check          # check dependencies
./zainstaluj.sh install-deps   # offer to install missing dependencies
./zainstaluj.sh status         # inspect the user installation
./zainstaluj.sh rollback       # switch to the previous user-installed version
./zainstaluj.sh autostart on    # enable the user monitor at login
./zainstaluj.sh autostart off   # disable its autostart
./zainstaluj.sh uninstall      # remove the user installation, retaining data
~~~

For an application startup check, run clamav-panel --selftest. A headless check needs QT_QPA_PLATFORM=offscreen. This check does not verify that system services are actively protecting files.

## Building packages

Run bash packaging/build.sh OUTPUT_DIRECTORY from the source tree. Building requires dpkg-deb and rpmbuild. The RPM uses the local distribution's RPM macros, so build it on the target distribution. The DEB is intended for compatible Debian and Ubuntu releases with Python 3.10 or newer.

The project has no selected license yet.
