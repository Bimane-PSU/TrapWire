<div align="center">

# A Better Antivirus

ABA is a free infostealer detector for Windows, macOS and Linux.

**Detect and freeze infostealers in the act.**

**[abetterantivirus.com](https://abetterantivirus.com/)** · [Install](#install) · [Changelog](CHANGELOG.md)

[![Download ABA](https://img.shields.io/badge/Download-ABA-30d158?style=flat-square)](https://abetterantivirus.com/download/)
[![Install on Windows, macOS or Linux](https://img.shields.io/badge/Windows%20%7C%20macOS%20%7C%20Linux-0078D6?style=flat-square)](#install)
[![Read the GPL-3.0 license](https://img.shields.io/badge/License-GPL--3.0-lightgrey?style=flat-square)](LICENSE)
[![Join the ABA community on Discord](https://img.shields.io/badge/Discord-Come%20say%20hi-5865F2?style=flat-square&logo=discord&logoColor=white)](https://discord.gg/9SBt5BvGjh)
[![Support ABA on Ko-fi](https://img.shields.io/badge/Ko--fi-Support-FF5E5B?style=flat-square&logo=kofi&logoColor=white)](https://ko-fi.com/vulnix)
[![50,000+ downloads](https://img.shields.io/badge/downloads-50%2C000%2B-30d158?style=flat-square)](https://abetterantivirus.com/download/)

<a href="docs/demo.mp4"><img src="docs/demo.gif" alt="Windows demo of ABA freezing a real Discord token stealer as it opens a decoy Discord login" width="800"></a><br>
<sub>In this recording, ABA froze a real Discord token stealer 158 ms after it opened the bait.<br><a href="docs/demo.mp4">Watch the catch with sound</a></sub>

</div>

**Keep Defender. Add ABA.** ABA works alongside Windows Defender. If stealer malware gets past your antivirus, the next file it opens could be a trap.

ABA plants fake logins, browser cookies and wallets where thieves look for the real ones. A crypto wallet stealer hunting for MetaMask or Exodus might open a decoy seed phrase. Ransomware might try to overwrite a fake password list. Either action can trigger a freeze. ABA shows you which program touched the file and cuts its internet access.

**Come say hi on [Discord](https://discord.gg/9SBt5BvGjh).** Talk to the developer, suggest the next bait or join a conversation about malware and reverse engineering.

**Found a bug?** Tell us on Discord or email [hello@abetterantivirus.com](mailto:hello@abetterantivirus.com). For security issues, follow [SECURITY.md](SECURITY.md) and email [security@abetterantivirus.com](mailto:security@abetterantivirus.com).

## How it works

### How canary files catch browser password and cookie theft

1. **ABA plants the bait.** A decoy browser profile holds fake passwords and session cookies. It acts as a honeypot on your computer.
2. **A stealer opens it.** A program collecting logins from every profile reaches for the fake one too.
3. **ABA freezes the program.** The alert names the program and the bait. You decide what happens next.

ABA recognises the apps you use. A new stealer can give itself away on its first read, even if ABA has never seen the file before.

<p align="center">
  <img src="docs/catch.webp" alt="ABA catch alert showing NitroGen-Free.exe frozen and disconnected after opening the Discord login bait" width="560"><br>
  <sub>The alert tells you which program opened the bait and what ABA did.</sub>
</p>

### When ABA catches a program

| Choose | What happens |
| --- | --- |
| **Kill it** | Ends the process and keeps the evidence. |
| **Unfreeze once** | Lets it run again without adding a trust rule. |
| **It's mine** | Lets it run and remembers your choice. |
| **Not mine** | Ends the program, blocks it from running again and quarantines the file. |

### Read the report and take action

The report puts the catch in order. See which command started the program, what it read, where it connected and what could launch it again.

- **Trace the download.** Review the command a site asked you to paste. Check the file's fingerprint on VirusTotal.
- **Stop a repeat.** Switch off the startup entry that brought the program back. Delete the stealer's Discord webhook from the report.
- **Cut the internet.** Take the computer offline while phone alerts still get through. Choose ntfy, Discord, Pushover or email. ABA can also alert you if protection stops.
- **Recover your accounts.** Open **I think I got hacked** for a checklist of what to change first, with QR codes to follow on your phone.
- **Undo ransomware damage.** On Windows and macOS, turn on **Ransomware undo** to keep system copies that ABA can use to restore changed files.

<p align="center">
  <img src="docs/history.webp" alt="ABA History with a timeline of catches, the baits each program opened and files in quarantine" width="800"><br>
  <sub>History groups catches by day. Select a program to retrace its activity or review a quarantined file.</sub>
</p>

## Install

[Windows installer](#windows-installer) · [PowerShell](#powershell) · [Silent install](#silent-install) · [macOS](#macos) · [Linux](#linux)

### Windows installer

Download **[ABA-Setup.exe](https://abetterantivirus.com/download/)** for Windows 10 or 11. Setup picks x64 or Arm64, plants the recommended baits and enables Balanced protection and automatic updates. Run it again to repair or update ABA and keep your settings.

**SmartScreen and file verification.** The installer isn't code-signed. In the folder where you saved it, run this in PowerShell and compare the result with the `ABA-Setup.exe` entry in [SHA256SUMS.txt](https://abetterantivirus.com/download/SHA256SUMS.txt).

```powershell
(Get-FileHash .\ABA-Setup.exe -Algorithm SHA256).Hash
```

If the hashes differ, stop. If they match and you trust the download, open Setup. If SmartScreen shows **Windows protected your PC**, choose **More info → Run anyway**. Keep Defender and Smart App Control on.

### PowerShell

[Read the install script](https://update.abetterantivirus.com/install.ps1), then run it in PowerShell.

```powershell
irm https://update.abetterantivirus.com/install.ps1 | iex
```

The script verifies ABA's signature on the checksum list and checks the downloaded files against it. On a first install, the app opens with a welcome tour and a safe way to try a catch.

### Silent install

```powershell
.\ABA-Setup.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART
```

Add options to the same command. An existing installation keeps its protection settings.

| Option | What it does |
| --- | --- |
| `/PRESET=balanced` | Choose `alert`, `balanced` (default) or `strict`. |
| `/BAITS=id,id` | Choose bait IDs from `aba bait catalog`, separated by commas. |
| `/USER=alex` | Protect the named Windows account. |
| `/AUTOUPDATE=0` | Turn off automatic updates. |
| `/NTFYTOPIC=my-topic` | Send phone alerts to your ntfy topic. |
| `/CLIPPERS=1` | Turn on the clipboard bait. |
| `/MINERS=1` | Turn on the hidden miner trap. |
| `/UNDO=1` | Enable ransomware undo. |
| `/NETSHIELD=malware,ads` | Choose lists separated by commas, or use `default`, `all` or `off`. |
| `/CANARYEMAIL=me@example.com` | Create canary tokens that send alerts to this address. |
| `/LOG=setup.log` | Save the setup log. Keep it to yourself as it can include your account and alert topic. |

### macOS

Download **[ABA-macOS.pkg](https://abetterantivirus.com/download/)** for macOS 14 or later on Apple silicon or Intel. In the folder containing the package, check it against the [macOS checksum list](https://update.abetterantivirus.com/releases/v0.12.3/SHA256SUMS-macos.txt).

```sh
shasum -a 256 ABA-macOS.pkg
```

Open the package only if the hash matches. If macOS can't verify the package, go to **System Settings → Privacy & Security → Open Anyway**. After installation, enable **File Access Monitor** under **Privacy & Security → Full Disk Access**. Run `sudo aba doctor` to check protection.

### Linux

On a systemd distribution with x64 or Arm64, [review the script](https://update.abetterantivirus.com/install.sh) and run it from your terminal.

```sh
curl -fsSL https://update.abetterantivirus.com/install.sh | sh
```

The script checks the signed checksum list and the download, then starts setup. Prefer a package? Install the [DEB or RPM](https://abetterantivirus.com/download/) for your architecture, then run `sudo aba install`. The desktop app needs WebKitGTK 4.1, available on Ubuntu 22.04+, Debian 12+ and Fedora 39+.

## Inside the ABA app

The screenshots show the beta interface. To try Network, Startup, Clean up and Vault, turn on beta updates in **Settings → Updates**.

| Screen | What you can do |
| --- | --- |
| **Home** | Check protection and watch ABA catch a harmless program in the safe test. |
| **History** | Review catches, open reports and see what's in quarantine. |
| **Baits** | Inspect a decoy safely, check its health or plant another one. |
| **Trusted** | Review the apps you approved and take back a decision. |
| **Network** | See where each program connects, how much it sends and what you've blocked. |
| **Startup** | Find out what runs at sign-in and switch off unwanted entries. |
| **Clean up** | Reduce system telemetry and remove unwanted Windows apps. Undo changes individually. |
| **Vault (preview)** | Encrypt files and notes on your computer. |
| **Settings** | Choose protection, NetShield lists, phone alerts, updates, language and appearance. |

Check protection and reach quick switches from the tray or menu bar. Streamer mode hides your name and bait locations. Choose light or dark mode and colour themes in English, Spanish, Brazilian Portuguese, French, German, Russian, Ukrainian, Turkish or Polish.

<p align="center">
  <img src="docs/baits.webp" alt="ABA Baits map with a MetaMask wallet selected alongside Discord, browser profiles, SSH keys and recovery codes" width="800"><br>
  <sub>Select a bait to see where it lives, when ABA checked it and what last touched it.</sub>
</p>

### What else can ABA catch?

- **Account theft.** Decoys cover Discord, Telegram, Steam, browser profiles, SSH keys, developer credentials and two-factor backup codes. ABA also guards real password stores against unknown readers.
- **Wallet theft.** Watch for attacks on MetaMask, Exodus, Electrum and Atomic Wallet. The clipboard trap catches programs that swap a copied wallet address and restores the original.
- **Browser tampering.** ABA watches for forced extensions, hidden desktops and suspicious access to decoy profiles in Chrome, Edge and Brave.
- **Rewritten apps.** Catch changes to Discord, Exodus and Atomic Wallet, plus attempts to send stolen data to Discord bots and webhooks.
- **Hidden miners.** A fake mining pool catches programs trying to mine on your computer.
- **System changes.** Get alerts for camera, microphone, remote access and network changes. ABA also watches for fake password prompts on macOS and attempts to bypass admin prompts or tamper with Defender on Windows.

### Network and NetShield

Block a site or address, or cut off internet access for programs launched from folders you mark as untrusted. NetShield checks DNS requests against your chosen malware, phishing and scam lists across apps. It forwards other requests to your usual DNS servers.

<p align="center">
  <img src="docs/network.webp" alt="ABA Network showing programs, countries, data sent and received, and the destinations contacted by a selected program" width="800"><br>
  <sub>Pick a program to follow its connections from your computer to the destination.</sub>
</p>

## ABA in the terminal

Run `aba` to open the live dashboard or `aba --help` for the command list. Use an administrator terminal for changes to protection.

| Command | What it does |
| --- | --- |
| `aba test` | Trigger a harmless catch. |
| `aba doctor` | Check protection. Use `aba doctor --fix` to repair problems. |
| `aba bait list` | List planted baits and their health. |
| `aba alerts` | Find a catch and its alert ID. |
| `aba kill <id>` | End the frozen process and save the evidence. |
| `aba resume <id>` | Let it run once without trusting it. |
| `aba trust <id>` | Trust the program behind an alert. |
| `aba release` | Reconnect, unfreeze and remove response blocks. |
| `aba preset strict` | Switch to the Strict response preset. |
| `aba update` | Check for an update and install it. |
| `aba uninstall` | Remove ABA and its baits. |

The [ABA CLI client](aba-cli/) opens the dashboard and runs commands on a computer with ABA installed.

## Common questions

### Can I use ABA alongside Windows Defender?

Yes. Keep your antivirus running. ABA watches for programs that reach for a decoy, even if the program was already on your computer when you installed ABA. [Compare ABA and antivirus](https://abetterantivirus.com/aba-vs-antivirus/).

### How can I try it safely?

Run the safe test from **Home** or type `aba test`. ABA starts a harmless program that opens a bait. Watch the catch, then check **History**. Leave the decoy files in place and use **Baits** to look inside them.

### What is File Access Monitor?

It's ABA's background service. On Windows you'll see `famsvc.exe` in Task Manager. Close the app window and the service keeps watching your baits. Run `aba doctor` to check it.

### How do updates work?

With automatic updates on, ABA checks about once a day. It verifies the signature on the release's SHA-256 checksum list, then matches the downloaded files to that list. [Read the changelog](CHANGELOG.md).

### How do I uninstall ABA?

On Windows, find **A Better Antivirus** in **Installed apps**. On macOS and Linux, run `sudo aba uninstall`. If you installed a Linux package, remove it with your package manager too.

## Support ABA

ABA is free and built in spare time. If it helped you catch something, [buy the developer a coffee](https://ko-fi.com/vulnix) or [join us on Discord](https://discord.gg/9SBt5BvGjh) and tell us what happened.

[![Support ABA on Ko-fi](https://img.shields.io/badge/Ko--fi-Support%20ABA-FF5E5B?style=flat-square&logo=kofi&logoColor=white)](https://ko-fi.com/vulnix)
[![Come say hi on Discord](https://img.shields.io/badge/Discord-Come%20say%20hi-5865F2?style=flat-square&logo=discord&logoColor=white)](https://discord.gg/9SBt5BvGjh)

## Build and contribute

Use the Go version in [go.mod](go.mod).

```sh
go build -o aba ./cmd/aba
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for the project layout and how to contribute.

## License

[GPL-3.0](LICENSE) · [ABA app licence](LICENSE-APP.md)
