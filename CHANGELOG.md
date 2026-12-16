# A Better Antivirus changelog

[Download ABA](https://abetterantivirus.com/download/) · [Installation guide](README.md#install)

## v0.12.3 · 2026-12-06

- When you try a trap, ABA tells you whether it sent a phone alert and explains any sending errors.
- You can turn off automatic trust for AI coding tools in Settings.
- Fixed stray characters in the macOS and Linux installer output.

## v0.12.2 · 2026-12-06

- The app, installer scripts and automatic updater now get releases from ABA's update site.
- Windows can freeze several programs opening baits at once.
- Catch reports finish sooner when a program leaves large archives behind.

## v0.12.1 · 2026-12-05

- ABA freezes suspicious Windows services as soon as they open a bait.
- Trusting a program from the Trusted screen also closes its outstanding warning.

## v0.12.0 · 2026-12-04

- Added alerts for attempts to weaken Windows Defender or browser password protection.
- ABA freezes fake macOS password prompts.
- ABA can repair Discord after a stealer alters the app.
- Added a Windows tray icon and an option to open ABA at sign-in.

## v0.11.2 · 2026-12-02

- macOS setup finishes even when a bait needs Full Disk Access. ABA plants it once access is granted.
- Uninstall now lists any bait files it couldn't remove.

## v0.11.1 · 2026-12-01

- Windows catches fake apps that launch Java or Python to steal logins.
- ABA freezes the launcher along with the stealer and cuts their internet access.

## v0.11.0 · 2026-12-01

- Brought the desktop app to Windows, macOS and Linux.
- Added NetShield to block harmful sites across apps.
- Added ransomware undo for Windows and macOS.
- Added a light theme, more languages and accessibility options.
- Catch reports can delete a stealer's Discord webhook.

## v0.10.2 · 2026-11-27

- Windows and macOS downloads now rely on ABA's signed checksum lists for verification.
- On macOS, check File Access Monitor's Full Disk Access if ABA warns you after an update.

## v0.10.1 · 2026-11-27

- Reduced false alarms from antivirus software on Windows.
- ABA can fetch a missing mining pool list and check it against the release checksums.

## v0.10.0 · 2026-11-26

- Open a full, printable report from the catch notification.
- Windows reports show whether data left the computer and where it went.
- Added a Start menu shortcut for past reports.

## v0.9.0 · 2026-11-26

- Added a trap for hidden crypto miners on Windows.
- Miner alerts identify the pool and the wallet receiving the proceeds.
- Setup now offers clipboard and miner protection.

## v0.8.0 · 2026-11-25

- Catch reports show which passwords, cookies or keys a program may have accessed.
- Fixed false alarms when a newly installed browser looks for profiles to import.

## v0.7.1 · 2026-11-22

- The clipboard trap now works with formatted text copied from browsers and editors.
- Alerts show the program's download address when available.
- Phone alerts identify the computer that sent them.
- Added Firefox profile decoys on Windows and macOS.

## v0.7.0 · 2026-11-22

- Added a Windows installer with repair and silent installation options.
- Added support for macOS and Linux.
- Added a clipboard trap for malware that swaps crypto wallet addresses.

## v0.6.0 · 2026-11-21

- ABA can freeze a stealer and the program that launched it together.
- Improved detection when several processes collect data from different apps.
- Added a way to plant individual baits from the catalog.

## v0.5.4 · 2026-11-19

- ABA freezes programs collecting several apps' data earlier in the sweep.
- The freeze now takes effect before a fast reader can finish opening the next bait.

## v0.5.3 · 2026-11-19

- ABA recognises its own bait health checks.
- Fixed a false alarm that could freeze an unrelated program during a check.

## v0.5.2 · 2026-11-19

- Added first-bait protection against downloaded Java, Python and Node.js stealers.
- ABA distinguishes downloaded scripts from tools installed through npm or pip.

## v0.5.1 · 2026-11-19

- The catch dialog asks directly whether to end the frozen program.
- Fixed the reversed wording that could lead you to end a program you recognised.

## v0.5.0 · 2026-11-19

- Added recommended and custom setup paths.
- Review your choices before installation.
- Repair or update ABA while keeping your settings.

## v0.4.0 · 2026-11-19

- Added detection for programs that sweep through several apps' baits.
- ABA checks for malicious code hidden inside Windows programs.

## v0.3.0 · 2026-11-18

- Choose **It's mine** to undo a response and remember a trusted app.
- Repeated reads of the same bait produce fewer popups and stay in the alert history.

## v0.2.0 · 2026-11-18

- Added automatic updates with signed checksum verification and rollback.
- Added manual update checks and version information in the dashboard.

## v0.1.0 · 2026-11-17

- Introduced decoy files, instant freezing and response settings for different alert levels.
- Added phone alerts through ntfy, Discord, Pushover and email.
- Added canary tokens that send an alert when used.
