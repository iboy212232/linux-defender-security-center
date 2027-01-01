# Detailed reference

# Linux Defender Security Center

A graphical panel for Linux to support ClamAV and preview security status, barrier and updates. It allows you to scan files, browse reports and manage background protection. Additional verification of AI logs is disabled by default.

## Quick Start

Unpack the project, go to its directory and run as a normal user:

```bash
./zainstaluj.sh check
./zainstaluj.sh install
```

The installer may request permission to install missing packages. After installation run `clamav-panel` from the application menu or from `~/.local/bin/clamav-panel`. The details of the dependency, uninstalling and configuration can be found below.

The Linux security panel shows the security status in the window and in the tray. In the view you will also find the last completed scan and shortcut to history. In a narrow menu window, it folds into icons. When you hit the icon, you will see the name of the module.

- **Checking ongoing** means that the panel is waiting for the results of the inspection or the first monitor report.
- **Incomplete safety data** appear when information is missing, e.g. from the SSH log or from the update control.
- **Needs attention** means the problem detected and takes precedence over the other states.
- **Everything's fine.** means that the checks have returned the results and the panel does not see the problem with security. Available updates and the number of login attempts are shown separately.

Clicking the line or icon opens the module page. The X button hides the window to the tray if available.
When a new problem arises (ClamAV, firewall, OpenSnitch, SELinux or AppArmor, disk space), the tray shows the notification; click opens the panel. The same problem doesn't repeat every 5 seconds, it won't come back until after repair and new failure. Virus detection is reported separately by service `clamav-notify`.

## Tiles
- **Virus protection** (ClamAV): state of protection, scans (fast/full/incremental, multi-threaded by clamd),
quarantine, detection, exclusion of manual scans with backups and rollback, restoration from quarantine to the old place. Change configuration by pkexec (password).
- **Firewall and net**, three tabs:
  - *Incoming (firewalld)*: services and ports of default zone; adding and deleting by pkexec, immediately and permanently (`--permanent`).
  - Outgoing (OpenSnitch)*: rule list, on/off and delete rule and service as a whole `opensnitch`. The rule files are 0600 for root,
    So read the rules and each change asks for a password (one per action). Daemon is loading the changes himself. Okay, let's make a connection. `opensnitch-ui`.
  - *Hearing ports*: TCP without local addresses, with program name (`ss -tlnp`; other people's processes without name).
  The tile is red when firewall or OpenSnitch doesn't work.
- **Updates**. Every 30 minutes, the panel checks the packages using the distribution manager. Gives the command to self-update. Does not install packages in the background.
- **SELinux or AppArmor**. The panel checks the SELinux mode or the state of the AppArmor kernel module. An active AppArmor module does not mean that every process has a forced profile. You'll check the profiles through `sudo aa-status`.
- **Disk**: file system occupation (`df`); red from 90%. Click to check the status of SMARTs disks asking for a password (`smartctl`).
- **SSH Login**: failed attempts of the last 7 days with service log `ssh` or `sshd` (requires access to the system log).

Another tile is `add_tile(...)` ct `Panel.__init__` plus refreshing its text in `refresh_summary`.

## System Packages

The release includes DEB packages for Debian/Ubuntu and RPM built for Fedora 45. Packages install the panel in `/usr` and make it available in the application menu. Dependence and availability of packages depend on distribution. Before installing check the totals of SHA-256 release.

```bash
sudo apt install ./clamav-panel_0.2.0_all.deb
# Fedora 45
sudo dnf install ./clamav-panel-0.2.0-1.fc45.noarch.rpm
```

Installed package is removed by `sudo apt remove clamav-panel` or `sudo dnf remove clamav-panel`. User data and settings remain in the home directory. Before removing, stop the monitor and disable its autostart in the panel. Do not run a file installer for the same system installation.

A recipe is available for Arch Linux `packaging/arch/PKGBUILD`. In unpacked project run `makepkg -si` in the directory `packaging/arch` as an ordinary user. The recipe builds a package from local sources.

Scripts and specifications for building packages are in `packaging/`. Command `bash packaging/build.sh KATALOG_WYNIKOWY` requires dpkg-deb and rpmbuild tools.

## Installation

Check [requirements](#requirements). In the project directory, run the installer as an ordinary user.

    ./zainstaluj.sh check  # check dependencies
    ./zainstaluj.sh install-deps  # offer to install missing dependencies
    ./zainstaluj.sh #  # install the panel
    ./zainstaluj.sh uninstall  # remove the user installation, retaining data
    ./zainstaluj.sh status  # inspect installed versions
    ./zainstaluj.sh rollback  # restore the previous version
    ./zainstaluj.sh autostart on|off  # manage user monitor autostart

In **Virus protection → Settings → Protection** select ♪ Run the whole panel in the background after logging in. From next login to desktop, the panel will start without window (`--background`). Open it from the application tray or menu. The option is disabled by default and works independently of the monitor's autostart.

In **Virus protection → Settings → Protection** The monitor autostart line shows the state and the change button. Applies to the user monitor which, when logged in, works without automatic quarantine. Autostart can be turned on and off while the monitor is running. The change concerns the next login and does not interrupt the observation. Command `./zainstaluj.sh status` check the link in `default.target.wants`. That's how he shows `enabled` also when the current monitor running from the panel has systemd status `transient`.

Installed copy contains directories `panel_ui` and `experimental`, so does not depend on the work directory nor `CLAMAV_PANEL_PROJECT`.
History, settings, alarm decisions and quarantine lie in `~/.local/share`, `~/.local/state`, `~/.cache` and `~/.config/clamav-panel` And they're not moved.
The operating monitor shall continue to use the version in which it was launched; the new version shall apply from its next start.

### Repair and uninstalling

Restart `./zainstaluj.sh` from unpacked project to fix program files, command and shortcut in menu. The script checks the check sum before re-use and before withdrawal of the update. When cleaning old versions only removes recognized installation files. Additional files and directories remain on the disk.

To remove the panel, keep the user monitor in it, close the panel from the tray and run `./zainstaluj.sh uninstall` in the project directory. The script removes the installed versions, shortcuts and autostart entries of the panel and monitor. Keeps settings, history, quarantine and alarm decisions. Does not remove ClamAV packages or change system services.

## Requirements

Command `./zainstaluj.sh check` only checks the availability of tools and imports of Python modules. It does not check the status of the service or the actuality of the virus databases.

Installer selects package manager on the basis `/etc/os-release` or `/usr/lib/os-release`.

Distributor family supplier control
| --- | --- | --- |
Fedora, systems of the RHEL family `dnf check-update` | `/etc/clamd.d/scan.conf` |
Debian, Ubuntu, Linux Mint `apt list --upgradable` | `/etc/clamav/clamd.conf` |
Arch Linux, Manjaro `checkupdates` or `pacman -Qu` | `/etc/clamav/clamd.conf` |
OpenSUSE `zypper list-updates` | `/etc/clamd.conf` |

The panel selects an existing configuration file from the above paths, with priority for distribution settings. Check the names of systemd units, read `LocalSocket` and `DatabaseDirectory` and looking `clamd` Also in `/usr/sbin`. After changing the service configuration run the panel again.

APT, Zypper and backup command `pacman -Qu` they use local indexes. An outdated index may skip new releases. On Arch Linux Tool `checkupdates` from package `pacman-contrib` uses a separate base and requires `fakeroot`. When one of these tools is missing, the panel uses `pacman -Qu`. On openSUSE Tumbleweed panel hints `zypper dup`, and on Leap `zypper update`.

Start `./zainstaluj.sh install` without `sudo`. Before installing the missing **required** script packages will display their list and ask for permission. Enter `tak` or `t`to run the package manager by `sudo` with automatic approval of the transaction. The system can ask for a password. Enter, refusal or non-response ignore the installation of packages. The script will recheck the dependencies and stop before saving the panel if the required tools are still missing.

Command `./zainstaluj.sh install-deps` complements the relationship itself. He asks separately for packages required and optional. The availability of packages depends on the version of the system and on repositories. The installer shall not add repositories. With available `apt-cache` skips optional packages without a candidate in the local APT index. The lack of optional tools does not block installation of the panel.

Bash, Python 3.10 or later with sqlite3 and PyQt6 (including QtSvg and QtNetwork) are required to run and basic scanning, `clamscan`, `nice`, `ionice` and standard system tools.

Clamd (service) is used for additional functions `clamd@scan`, `clamav-daemon` or `clamd`), clampscan, freshclam, clamonacc (background protection), systemd, pkexec, setfacl, setpriv, flock, findmnt and Isblk.
For net tile: firewall (`firewall-cmd`), opennitch (service) `opensnitch`, `opensnitch-ui`), `ss` (iproute).
In the Wayland session, the installer checks whether Qt can load the display plugin. In Debian and Ubuntu delivers it `qt6-wayland`, Fedora 45 `qt6-qtbase-gui`, in Arch Linux `qt6-base`, and in openSUSE Tumbleweed `libQt6Gui6`. The panel prefers Wayland and respects its own setting `QT_QPA_PLATFORM`. When X11 is also available, no plugin is a warning unless Wayland was forced to.

Other tiles use distribution package manager, auxiliaryly `getenforce` for SELinux, `smartctl` (smartmontools), `journalctl`.
System Quarantine supports `/var/quarantine` and `/root/quarantine`. Button **Load with admin privileges** read the file names of both directories by pkexec on request. The usual refresh reads only `/var/quarantine` with user permissions.
System settings files (override clamonacc with --fdpass --move=/var/quarantine, OnAccess* entries in the clamd configuration)
you have to have set separately, the panel does not create them (except multifaceted mode and exclusion).

### Check after installation

Execute `./zainstaluj.sh status`, then `~/.local/bin/clamav-panel --selftest`. The test activates the interface and reads local statuses. Version without running display server requires `QT_QPA_PLATFORM=offscreen`. A local ClamAV signature database is needed for scanning.

When a panel cannot connect to a clamd socket, it uses manual scans `clamscan`. The user monitor requires systemd and cgroup v2 sessions. In order to limit the transfer, it also needs a local block device. AppArmor or SELinux policies may restrict access to private Clamd files. Network rule management concerns firewall and OpenSnitch. The panel does not change the configuration of UFW.

### SELinux and AppArmor

In Mode **Automatic** panel checks whether SELinux enforces rules and whether switch `antivirus_can_scan_system` It's off. If both conditions are met, a scan covering the home directory or part of it uses local `clamscan` with current user permissions. This also applies to the whole scan `/home` or `/`. The scan could take longer. The manual choice of method remains in force. Rejection by system `clamd` means incomplete scan.

When the AppArmor profile is in the system `/etc/apparmor.d/usr.sbin.clamd`, monitor and re-scan use private work directories in `/tmp` with privileges `0700`. On systems with `/tmp` in the RAM memory, opening large archives increases memory consumption. Reports and quarantine remain in existing locations. The panel does not change profiles, extortion mode or SELinux switches.

## Restore and False Alarms

### AI logs (option disabled by default)

Select **Virus protection → Settings → Protection → Verify false alarms in AI logs**. The option is common to the panel and user monitor. The change shall be effective from the next detection, without restarting. Setup is saved locally in `~/.config/clamav-panel/ai-logs`.

When the option is disabled, ClamAV scans logs like regular files. The panel does not analyze the content of the conversations to recognize false alarms. Disabling options retains previous reports.

When switched on, the panel and monitor can locally read JSONL logs from `~/.claude/projects` and `~/.codex/sessions`. The monitor may silence the repeated notifications after additional inspection. That doesn't change the quarantine decision.

**New Claude Code and Codex calls.** Panel automatically checks only known detection `Vbs.Downloader.Agent-1388720` in user logs. Check the path, call ID and JSONL structure. It compares quotes with hand-tested examples and a well-known list of documentation extensions. The additional scan shall check the whole original with all matches and the remaining records separately. Another signature, unknown context, change during control or lack of unambiguous result leave an active warning.

In the history and export of TXT the result goes to the auto verified false AI alarms section. In JSON it is marked `auto_ai` ct `false_positives`. The next time the panel hits, it re-controls. Automatic decisions do not extend the collection of manually verified examples and do not exclude logs from subsequent scans.

In the scan reports, the panel separates manually verified false alarms in AI logs from active detection. Each such entry retains the ClamAV and SHA-256 results. The decisions are local (table `reviewed_logs` in the history database). The panel checks the exact path, signature and shortcut of content. If full JSONL records are added to the unchanged verified content, the panel will run an additional process at the end of the scan. `clamscan`. Check the entire log and separately all additions from manual verification. The earlier alarm remains marked as false only if the log only reports a known signature, and the note has a OK score. Report means this field control. `append_checked`. Change of previous content, incomplete recording, error or timeout (180 s) leave an active alarm. The log limit is 16 MiB, a single written entry 1 MiB. The JSONL format itself and the directory of calls do not give an exception. Decisions do not change the configuration of ClamAV or quarantine.

### Restore Files

Restore SHA-256 files to
`/var/lib/clamav/panel-allow.fp` (except for all identical copies in the system) and reloads Clamd. Revocation: Remove line from this
file i `sudo clamdscan --reload`.

If you reload the database or save the file fails, the panel will undo the added entry and ask you again to reload the clamd. Existing entries shall be retained.

## Scan scope
The scan works with user permissions. The panel separately indicates the number of unavailable tracks (one directory may contain multiple files) and other omissions, e.g. files above 100 MiB. Also skips links, empty files and excluded directories. The list of paths goes to a private temporary directory, so on large disks you need space for this list.

Panel takes into account application cache directories and `~/.cache`, even if it's the same `~/.cache` It's on the exclusion list. Separate exclusion of subdirectories is still in force. This does not change the configuration of protection in the background.

In multitext mode (clamdscan or Unix socket), the file that disappeared after entering the list goes to the omitted ones. The panel continues to scan, gives the number of such files and shows the first 50 tracks in the messages. An error in accessing an existing file means a scan incomplete.

Scan changes checked the home directory from the beginning of the last successful scan of this directory, whole system or changes. Just a scan of the home directory. When the date is missing, the panel is searching in the history of a completed home directory scan. Scanner error, cancellation, and empty list do not move this date. Files that exceed the limits of the analysis are not a scan error: the panel gives their number as "without a verdict' and records the paths in the report. This scan does not move the scan date of the changes, so another scan of the changes will check them again. After changing the permissions, removing the exclusion or updating the signatures it is worth doing a full scan.

## Performance profiles and benchmark
Select **Virus Protection → Settings → Performance** And set up a profile. The button leads to the same settings **Productivity** on the scan card. Savings launches up to 2 customers clampscan, Balanced up to 6, Powerful up to 10, Maximum up to 14. The automatic uses the best result of the last completed benchmark, and before the first test uses 6 customers. A small scan may need fewer trials. Selecting a profile also sets the global MaxThreads limit in the clamd configuration. The priority of a single thread camscan and benchmark can be found in **Settings → Performance**. The "Efficiency" button on the scan card opens the same page.

In the tab **Productivity** unwind **Scan method and performance tests** and choose **Run Test**when the computer is not loaded. After warm-up, the panel compares 2, 4, 6, 8, 10 and 14 customers in three rounds of different order. Each sample uses 840 new text files in a private directory in /tmp (approximately 24 MiB). Client and scanner working time is measured without generating a sample. The result of the files/s does not provide for the time of scanning of archives or other disks.

After a successful test, the panel turns on the Automatic profile with the highest median. The profile and results are stored in ~/.local/state/clamav-panel/performance.json. Cancellation or error retains previous settings. The tests only change the number of customers with the constant engine limit. After measuring the panel adjusts MaxThreads to the winning profile. The result does not change the date of the scan or exclusion.

The panel reads the current limit with clamd. When the saved profile and the engine have different limits, use the "Set" button next to the profile. Just opening the program doesn't change the settings. Changing the limit requires authorization by pkexec and interrupts security for a moment. The panel saves a copy of the configuration and restarts the clamd and the active clamav-clamonacc service. At a failed launch, he's trying to restore the previous configuration. Pgrep, awk and flock are also required.

If OnAccessMaxThreads is greater than or equal to the new MaxThreads, the panel lowers them to MaxThreads minus one. When increasing the limit, it returns to the previous setting when it is lower than the new limit. For the default value 5 this means 1 thread of protection in the background at the limit of 2 and 3 threads at the limit of 4. This may slow down file handling during the scan. Configurations with active Include require manual limit change.

## Skipping unchanged files
In **Settings → Performance** The option to skip files unchanged from the clean scan is enabled by default. The cache uses only the Unix socket method: the panel opens the file and transmits the clamd descriptor. OK score goes to `~/.local/state/clamav-panel/clean-cache.sqlite3` only if the device, i-narrow, size, mtime and ctime of this descriptor match the list of files before and after the analysis. clampscan itself opens the file on the path, so we do not remember its results. Therefore, when enabled, the automatic mode selects the socket. Another scan skips a file about the same values. Change of content, permissions or name (ctime) or change of file cancels the match after i-neck. The results expire after 10 and 14 days. The i-neck device shall set a fixed time limit for the alert concerned. This also applies to alerts prior to the update.

The Unix socket can recognize a copy of SHA-256. The panel calculates file shortcuts from 256 KiB for JAR, APK, MSI, EXE, ZIP and DLL extensions and files with size known from shortcut memory. He reads the open descriptor and checks his identity before and after the reading. Between scans, it uses only shortcuts associated with the important result of OK and the same version of ClamAV and database reported by Clamscan. Hitting SHA-256 counts for proven files, without prolonging the validity of the result.

When memory is switched on, files with exceeded analysis limit are found with another normal scan at the end of the list, unless they have changed since the previous scan. The multifaceted panel runs in this queue up to two tasks simultaneously. This file still needs to be checked.

Firefox, Chromium and Google Chrome cache and Claude and Discord Local Storage/leveldb can be separately excluded in performance settings. The option is disabled by default and only applies to home directory scans. The hint shows the exact paths.

Each detection, file without verdict and access error removes the file from memory, including when the option is disabled. When the removal fails, the panel deletes the entire memory. Memory only works on local disks (btrfs, ext4, xfs, f2fs, bcachefs). It's not used by interchangeable media, catalogs in `/run/media` and `/media`, network systems or FUSE. On such media, times and i-knots can be forged on another computer. Full system scan, change scan and single-clamscan do not use memory. The report indicates the number of omitted files (`cached`), and the scan that skipped all the files ends with the state of the end.

The cache file has 0600 permissions, but the process operating in your account can change it as well as the scan history. When you suspect an infection, turn off the option before the scan.

## Automatic re-analysis

**Files that change when scanning.** When a scan through Unix socket detects a change of the file or its temporary emptying, the panel at the end of the scan repeats the control of the current version up to three times. Before the next rounds wait 0.25 s, 0.5 s and 1 s. Only ever changing or empty files reach the next round. If the file remains empty, in the third sample the panel transfers it to ClamAV and requires a confirmed OK result. It works regardless of resetting the ClamAV limits.

After a stable result OK panel counts a file once, with the current size, without error and without saving this version in the memory of clean results. After three failed tests, the scan remains incomplete. Detectors, reading errors and exceeded limits retain their own status. Trial and path numbers are in history and export TXT and JSON (`changed_details`).

In **Settings → Performance** The option "Retry analysis after exceeding the limit" is enabled by default. The panel after the main scan only repeats analyses interrupted by the ClamAV limit. The second round covers only files that have again reached the limit. Detectors, reading errors and file changes do not run the next round.

Ride time for file Archive levels Max. tasks
| --- | ---: | ---: | ---: |
. . . . . . . . . . .
. . . . . . . . .

Each round triggers an additional process `clamd` in user account with private socket and database from the directory configured in clamd (default `/var/lib/clamav`). The panel does not change the configuration or restart system protection. Both rounds have limits of 100,000 internal files, 512 MiB per file and 1800 MiB for analysis. There is still a limit of 100 MiB when creating an initial list. Additional engine needs RAM memory for signatures and space in `/var/tmp` To analyze archives. If it cannot be activated, the panel will give the cause and maintain the outstanding results.

On the tab **Scan** you can see the number and progress of the round, time limit, active tasks, number of OK results, memory records and files without a verdict. To-do limits and pause in multi-text mode refer to the allocation of subsequent files. The cancellation stops the extra engine. In history and export there is a summary of both rounds and a list of results obtained OK.

With the memory enabled, each confirmed OK result from the re-analysis goes straight to the database for the unchanged version of the local file. The panel compares SHA-256 candidates of the same size and rereads a copy before using the result. It does not apply this optimization on USB media or when memory is switched off. Files that continue to exceed the limits remain without a verdict.

## Notifications and measurements

Announcement "Monitor" • Unverdicted scans are about protection in the background. "Show files" displays tracks, causes and number of repetitions. The list is available locally in a private file `$XDG_RUNTIME_DIR/clamav-panel/monitor.unresolved.json` (0600) for the current start-up. It's not in the manual scan reports.

When the time is exceeded, the monitor returns to the file itself after at least 5, 30 and 120 seconds. It waits up to 15, 60 and 180 seconds for normal files and up to 210, 240 and 300 seconds for expensive analyses. After three failed attempts, the warning remains. The new record can run another analysis. The OK score or the missing file deletes the entry and the detection remains an alarm. Restarting the monitor starts a new session and does not confirm the results of the previous one.

The panel reports each monitor problem separately. Starting and ending the registration of directories does not renew warnings. If the problem is disappeared and returned without a verdict, another smoke will appear at the earliest 30 minutes after the previous panel session. The condition remains visible in the window. The restriction does not cover the detection of hazards.

The history and export of the report include the time to create a list and scan that can overlap, and the share of hits in memory. For Unix socket, the panel also saves the number of failures, up to 20 tracks with the longest operating time and the sum of the task time with the exceeded limit. This time may exceed the time of the entire scan when the tasks work in parallel. Before sharing the report, check the tracks recorded in it.

## During scanning
In multi-text mode, the panel begins to transfer files to clamd when creating the list. As long as the number of files is unknown, the bar shows activity. Then you can see the percentage, the number of files checked, the average speed, the speed of the last 15 seconds and the expected time to the end. The average includes searching and skips full stop time. Respect can change, especially with large archives.

- **Hold** Stops searching and assigning new batch. Started parties finish their jobs. Restoration works in the same panel session.
- **Task Limit** changes the load only during the current scan, from one client to the limit of the selected profile. The limit shall be reduced when the lot is finished. It does not require a password or restart service.
- **Cancel** interrupts the scan also during pause. Doesn't change the incremental scan date.

Pause and task limit are available when scanning by clamd. A simple clamscan is waiting for a full list of files. Progress is also visible on the main page and in the icon smoke in the tray.

### Live statistics
The chart shows the last 60 seconds of active scanning. Each point and maximum refers to the average number of files per second from the window up to 15 seconds. MB/s and GB are estimated based on the size of files collected before scanning. They don't measure disk readings or unpacked archive contents. In clamscan mode progress is based on messages about starting file scanning.

The CPU is the share of the engine process in the total time of the computer processor. RAM is a resident memory (RSS). Shared Clamd can simultaneously support background security and other scans. The number of threads occupied comes from the periodic reading of STATS and may take into account the query itself. No data were marked with a line.

### History and reports
In new reports develop **Other omissions of the path and causes**to see all the positions from this counter. The list includes files above 100 MiB, paths with CR or LF characters, selected directly links and excluded paths and files that disappeared after the list was created. TXT exports contain the same list and JSON saves it in the field `omissions` (`path`, `reason`). Older reports keep up to date.

In **Virus protection → History** you will find manual scans started in this version, also cancelled, incomplete and completed by error. Please select the entry and click "View the report" or double click the poem. "Expport..." saves a single report as text UTF-8 or JSON. "Delete the entry "remove" only the selected history report without changing the date of the incremental scan, files in quarantine or exported copies.

The review and storage icon indicate the number of the report with the latest unexplained detection. The panel distinguishes between the current result and previous warnings. When AI logs are checked, if a later report confirms a false alarm for the same version of the log, the summary skips this specific hit after checking the path, signatures, file identity and SHA-256. The remaining findings still require attention. To remove the warning, restart scans of all previously indicated paths with the same USB disclaimers and mounts. One report must include all these tracks given directly, without detection, omissions, errors, access refusals and files without a verdict. The scan itself or the choice of the master directory alone is not enough. If the older report does not contain paths, the panel will keep a warning as long as the report is in history. The warning also disappears when none of the files detected are no longer under his path. New reports record i-none of the files found: before a photo of the warning panel searches the scope of the scan in the background and if it finds the same file under a different name, it leaves a warning with a new path. The file transferred outside the scope of the scan or changed after the transfer will not be found.

Reports go local to `~/.local/state/clamav-panel/history.sqlite3`. Base and exported reports are created with 0600 permissions. They may contain scanned directories, detected files and error messages. Go through them before they're made available. The panel does not save the full list of properly scanned files. Benzmark and automatic background protection do not create entries here. The withdrawal of the version of the program leaves the database on the disk.

## Scan from command line
`clamav-panel --scan-home` scans the home directory, and `clamav-panel --scan PATH…` specified files and folders. If the panel works, the command passes the scan to its window through the socket `$XDG_RUNTIME_DIR/clamav-panel/control` (directory 0700, socket only for this user). The scan runs in the window like a scan from a button: with a progress bar, method and settings from the panel and an entry in history. The command prints `OK` or the reason for the refusal, e.g. the panel already scans, and ends with code 1. When the panel does not work, the command opens it, waits for the Clamd state and starts scanning.

## Schedule, USB and file drag
Select **Schedule** on the main screen, **Virus protection → Scan → Change schedule...** or **Change the schedule...** from the icon menu in the tray. The card will open **Settings → Schedule and USB**. In the field **Frequency** Select **Daily** or **Weekly**. Choose the day of the week with a weekly scan. Set the time and range or uncheck the automatic scanning to disable the plan.  **USB carriers** Local `~/.local/state/clamav-panel/schedule.json`. It does not require the privileges of the administrator.

- **Schedule** is initially disabled. You can plan one repeatable scan every day or on the selected day of the week, at a local time. Select home directory, full scan, scan changes after scanning your home directory or system or your own folder. When a scan or benchmark is in progress, the plan awaits. The panel has to work, it can be hidden in the tank. It doesn't wake up the computer and it doesn't start alone. Once reopened or reopened, one outstanding deadline is made up.
- **USB** detects installed USB volumes under `/run/media/`, `/media/` and `/mnt/`. Open the flash drive in the file manager if the system did not automatically mount it. The panel shall not mount or unmount devices. By default, he's asking for a scan of a new carrier. You can select automatic or manual scan only. The carriers already installed at startup can be checked with the USB Scan button. If another scan is ongoing, the connected carrier is waiting for its completion. Disconnecting or reassembling during scanning causes incomplete scan. A scan of the entire system is still missing these locations.
- **Drag** It works all over the window when the scanner is free. Drop one or several local files or folders. The panel will start scanning and open a view of progress. Internet links are not downloaded. Repeating paths and files contained in a simultaneously dropped folder are checked once.

All three ways of running are used to exclude manual scans and write a report in History. The USB scan, single files and subdirectories does not change the date of the change scan reference.

## Scan methods
In **Virus protection → Settings → Performance → Scan method and performance tests** Choose "clamdscan" or "Unix socket" or "Automatic." Both methods use local clamps and user permissions. With a direct connection, the panel transmits open-to-read file descriptors in the IDSESSION / FILDES session. During longer analysis, the panel sends every 45 s of PING to maintain the session. The response number distinguishes PONG from the verdict for the file. The maintenance of the connection does not prolong the limit of analysis nor 300 s of waiting for response. It does not start a customer for each batch. After the communication problem repeats the unconfirmed part of the party by clamdscan. Further parts return to the nest until the third failure in a given scan. ERROR's single reply to the file does not interrupt the session. In case of file opening error it means scan as incomplete. The batch size depends on the number of free tasks and file sizes. Files above 16 MiB go to individual batches, with the changed limit of the size of the scanned file.

Compare the method, it performs three tests of each method with the current customer limit. In each sample it generates 420 files of the same size and modified content. Does not change the settings of the service. Automatic mode selects a higher median for the saved limit, and without measurement it uses clampscan. The separate start benchmark is still testing the number of customers clamdscan. The results on the samples do not guarantee the same advantage on other files.

## Load adjustment
In the tab **Productivity** and during multitext scan you can change the mode without restarting the service. The selection is stored in the panel settings. The limit of tasks selected during scanning is the upper limit only for this scan. Started parties finish their work before reducing the load.

- **Manual** (default) leaves the selected limit.
- **Game Mode** limits the scan to one task. It can also be used without GameMode.
- **Adapting** every about 5 seconds checks the available signals. He usually uses half the limit, at least one task. Returns to the full limit when idle or blocking a session reported by loginctl. When unloading the battery or loading the CPU outside of the engine from 55%, it has two tasks at most. From 80°C limit the scan to one task. Active Gamemode, temperature from 90°C or other CPU load from 85% stop batch allocation. When the game is finished, the temperature drops below 82°C and loads below 65% of the panel slows down the corresponding locks. The user's pause requires manual resumption.

During the scan, the panel gives the limit and reason for the decision, and in adaptive mode also available CPU, temperature and PSI I/O measurements. From the file `/proc/pressure/io` Download `full avg10`means the average percentage of time when all active tasks were waiting for entry and exit operations. It's a measurement for the whole system. From 5% the panel limits the allocation to one task and less than 2% removes this limitation. Started parties finish their jobs. Pause comes first.

Adaptive mode uses readouts from /proc, /sys, loginctl and optional gamemoded. It detects games using GameMode. No data from the sensor turns off the corresponding rule. The temperature comes from supported CPU sensors and the thresholds are scan control settings. The regulation does not change MaxThreads or protection in the background. Benchmarks retain constant test limits.

## Monitor and performance tests

The user monitor checks the controllers available in the systemd session. With a full delegation, the private engine has a CPU limit of 75%, 3 GiB memory and 32 and 8 MiB/s reading and writing respectively. Without the CPU or I/O controller, the engine retains a low priority, without a rigid limit for the resource. If the memory controller is missing, the limit of 3 GiB applies to the process address space. The details of the monitor show these differences. The Panel does not change the system rules for the posting of resources.

For administrative operations, you need an active polkit agent in a graphic session. When the password window does not appear, check the agent and account permissions. One compatible agent can be used in Sway sessions without a desktop agent, e.g. MATE (`mate-polkit` on Ubuntu 24.04). In a test session of Sway in Ubuntu, an independent agent `policykit-1-gnome` He stopped working. Don't start another agent next to a working desktop agent. In OpenSUSE command `pkexec` is included in the package `pkexec`, `lsblk` and `findmnt` ct `util-linux-systemd`.

The monitor gives the number of gaps according to the reason in the current directory registration. It differentiates refusal of access, another device, a non-directory path and a link error. The counters don't contain paths. Older versions only reported the sum, so the panel does not assign them the reason.

The button in the header starts or stops the system service `clamav-clamonacc` or `clamonacc` without changing the autostart. After confirmation, the panel checks whether the configuration file determines the protection range (`OnAccessIncludePath` or `OnAccessMountPath`) and engine socket (`LocalSocket` or `TCPSocket`). Runs a clamp and by clamdscan orders a scan of a short control text. Only after his success does he launch Clamonacc and check the status of the service. If the engine rejects the base signatures, update the database by freshclam in the same distribution. Stop Clamonacc leaves the engine available for manual scans. Bookmark **Protection** shows the autostart, the state of the separate test and the last measurement. Toggle autostart is only available for a working service. Stopping service does not disable autostart. The active service itself does not confirm blocking.

Enabling multilinks only restarts the engine. When wrong, the panel withdraws the change of the socket file. After changing the Clamd configuration, the panel uses try-restart only for the operating monitor. A manual list of directories is not needed for new trials.
