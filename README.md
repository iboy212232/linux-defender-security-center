# Linux Defender Security Center

A desktop interface for ClamAV and common Linux security tools. Run scans, review detections, manage quarantine and check the status of your firewall, updates and system security from one window.

## Getting started

From the unpacked source directory, run the installer as your regular user:

```bash
./install.sh check
./install.sh install
```

The installer checks for missing dependencies and asks before installing system packages. If you prefer to review them separately, run `./install.sh install-deps` first. Once installed, open **Linux Defender Security Center** from the application menu or run `~/.local/bin/clamav-panel`.

The user installer supports APT, DNF, Pacman and Zypper. Available packages depend on your distribution and enabled repositories. The installer does not add repositories or enable system protection on its own.

### System packages

Releases also include a DEB and a Fedora RPM. Check the release's `SHA256SUMS` before installing, then use your distribution's package manager. For example, for v0.2.1:

```bash
sudo apt install ./clamav-panel_0.2.1_all.deb
# Fedora 45
sudo dnf install ./clamav-panel-0.2.1-1.fc45.noarch.rpm
```

For Arch Linux, the source tree includes `packaging/arch/PKGBUILD`. Run `makepkg -si` from that directory as a regular user.

Choose either the system package or the user installer. Before removing a system package, stop the user monitor and disable its autostart in the panel. Package removal retains your settings, scan history and quarantine.

## What you can do

- **Scan files.** Scan your home directory, the system or a selected folder. You can also drop files into the window. Results show skipped files, access errors and analysis limits.
- **Review detections.** Browse scan history and quarantine. Restoring a system-quarantined file may add its SHA-256 to ClamAV's allow list and reload the daemon. Review the detection first. Permanent deletion cannot be undone.
- **Check the system.** The overview brings together ClamAV, updates, firewall status, SELinux or AppArmor, disk usage and SSH activity. When information is unavailable, the panel reports that separately from a confirmed problem.
- **Manage network rules.** Where firewalld and OpenSnitch are available, review their rules and listening TCP ports. Administrative changes use polkit. The panel does not manage UFW.

### Monitoring and scheduling

The optional user monitor watches new writes under `/home`. Autostart is off by default, and the monitor does not automatically quarantine files. The panel can also control the system `clamonacc` service when it is configured and supported by the kernel.

Daily and weekly scans run while the panel is open. They do not wake the computer. USB scanning can be manual, prompt after connection or start automatically once a device is mounted.

### Performance and privacy

Settings → Performance contains scan profiles and benchmarks. Daemon-based scans can adjust concurrent tasks. The optional clean-file cache checks file identity and the engine and database versions before reusing a result. Disable it when investigating a suspected compromise.

Local verification of known false positives in AI conversation logs is optional and disabled by default. It can suppress repeated notifications for supported records without changing ClamAV's verdict or quarantine decisions.

Scan reports are stored under `~/.local/state/clamav-panel` and may contain file paths and error messages. Review exports before sharing them.

## Requirements

The panel needs Python 3.10 or newer, PyQt6 with QtSvg and QtNetwork, Bash, ClamAV's `clamscan` and standard Linux utilities. Scanning also requires a local ClamAV signature database.

Some features need additional tools. `clamd` and `clamdscan` provide daemon-based scanning, while manual scans can fall back to `clamscan`. The user monitor uses systemd user services. Administrative actions need `pkexec` and a graphical polkit agent. Native Wayland sessions need the Qt Wayland plugin, and SMART checks need `smartctl`. SSH activity is read from the system journal when accessible.

## Installer commands

```bash
./install.sh check           # check dependencies
./install.sh install-deps    # offer to install missing dependencies
./install.sh status          # inspect the user installation
./install.sh rollback        # switch to the previous installed version
./install.sh autostart on     # start the user monitor at login
./install.sh autostart off    # disable monitor autostart
./install.sh uninstall       # remove the user installation, retaining data
```

For a startup check, run `clamav-panel --selftest`. On a headless system, set `QT_QPA_PLATFORM=offscreen`. This checks the interface and reads local status; it does not verify active system protection.

## Building packages

Run `bash packaging/build.sh OUTPUT_DIRECTORY` from the source tree. You need `dpkg-deb` and `rpmbuild`. Build the RPM on the target distribution, since it uses that system's RPM macros.

See [the reference guide](docs/REFERENCE.md) for configuration details. The project does not yet have a selected license.
