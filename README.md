# Linux Defender Security Center

Linux Defender Security Center is a desktop interface for ClamAV and common Linux security tools. You can scan files, review detections and manage quarantine from the same window that shows firewall and update status.

## Getting started

Unpack the source archive, open a terminal in the project directory and run the installer as your regular user:

```bash
./install.sh check
./install.sh install
```

The installer checks for missing dependencies and asks before installing system packages. To check and install dependencies separately, run `./install.sh install-deps`. After installation, look for Linux Defender Security Center in the application menu or run `~/.local/bin/clamav-panel`.

The installer supports APT, DNF, Pacman and Zypper. Which packages it can install depends on your distribution and enabled repositories. It leaves repository configuration and system protection settings alone.

### System packages

Releases include a DEB and a Fedora RPM. Check the files against `SHA256SUMS` before installing. For v0.2.1, use these commands.

```bash
sudo apt install ./clamav-panel_0.2.1_all.deb
# Fedora 45
sudo dnf install ./clamav-panel-0.2.1-1.fc45.noarch.rpm
```

On Arch Linux, run `makepkg -si` as a regular user from the directory containing `packaging/arch/PKGBUILD`.

Use either the system package or the user installer. Before removing a system package, stop the user monitor and turn off its autostart in the panel. Your settings, scan history and quarantine are retained when you remove the package.

## What you can do

- Scan your home directory, the system or a folder you select. You can also drop files into the window. Scan results show which files were skipped and where access errors or analysis limits occurred.
- Browse scan history and quarantine. Before restoring a system-quarantined file, review the detection. Restoring it may add its SHA-256 to ClamAV's allow list and reload the daemon. Permanent deletion cannot be undone.
- Check ClamAV, updates, firewall status, SELinux or AppArmor, disk usage and SSH activity in the overview. The panel distinguishes missing information from a confirmed problem.
- Where firewalld and OpenSnitch are available, review their rules and listening TCP ports. Administrative changes use polkit. The panel does not manage UFW.

### Monitoring and scheduling

The optional user monitor watches for new writes under `/home`. It won't start at login unless you enable autostart, and it doesn't automatically quarantine files. If the system `clamonacc` service is configured and the kernel supports it, you can control it from the panel.

Daily and weekly scans run while the panel is open. The schedule won't wake the computer. For mounted USB devices, you can start a scan manually, get a prompt or scan automatically.

### Performance and privacy

Find scan profiles and benchmarks under Settings → Performance. During daemon-based scans, you can adjust the number of concurrent tasks. The optional clean-file cache checks file identity and the engine and database versions before reusing a result. Disable it when investigating a suspected compromise.

Verification of known false positives in AI conversation logs runs locally and is off by default. For supported records, it can suppress repeated notifications. ClamAV's verdict and quarantine decisions stay the same.

When enabled, the panel recognizes Codex guardian sessions and Claude subagent logs. It stores ordered record hashes for manually reviewed versions. If only timestamps or sequence numbers change, the panel checks the full log again and separately scans the metadata and any appended records. Unknown quotes, conflicting session IDs and incomplete checks leave the alert active. Verification supports logs up to 24 MiB and records up to 2 MiB. Larger files still go through ClamAV.

Scan reports are stored under `~/.local/state/clamav-panel` and may contain file paths and error messages. Review exports before sharing them.

## Requirements

The panel needs Python 3.10 or newer, PyQt6 with QtSvg and QtNetwork, Bash, ClamAV's `clamscan` and standard Linux utilities. Scanning also requires a local ClamAV signature database.

Daemon-based scans use `clamd` and `clamdscan`. Manual scans can fall back to `clamscan`. The user monitor runs as a systemd user service. For administrative actions, you'll need `pkexec` and a graphical polkit agent. Native Wayland sessions need the Qt Wayland plugin, and SMART checks need `smartctl`. The panel reads SSH activity from the system journal when it has access.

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

For a startup check, run `clamav-panel --selftest`. On a headless system, set `QT_QPA_PLATFORM=offscreen`. The check opens the interface and reads local status. It doesn't verify that system protection is active.

## Building packages

From the source tree, run `bash packaging/build.sh OUTPUT_DIRECTORY`. The build needs `dpkg-deb` and `rpmbuild`. Build the RPM on the target distribution so it uses that system's RPM macros.

See [the reference guide](docs/REFERENCE.md) for configuration details. 

License:
This project uses [MITNC-1.1](LICENSE), the MIT + No Capture License. It permits commercial use subject to its exclusions for certain AI research and access practices. It is a source-available license and is not OSI-approved. See the [license project](https://github.com/the-shop/mitnc/tree/v1.1) for background.
