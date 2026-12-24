# TrapWire

TrapWire is a defensive endpoint-monitoring project based on **A Better
Antivirus**. It uses decoy files (canary data) to identify programs that
attempt to access credentials, browser data, wallets, or other protected
application data. The existing response engine records the process and
supporting evidence, and can freeze a suspicious process according to the
configured protection policy.

## Features

- Decoy data and bait-file monitoring on Windows, macOS, and Linux.
- Process, file, and network context for recorded alerts.
- Dashboard and command-line workflows to review and respond to alerts.
- Optional Windows privacy heuristics warn about background programs importing
  keyboard-monitoring APIs. These heuristic alerts do not freeze or terminate
  a process.
- A possible screen-capture warning requires capture-related imports, at least
  three recent image files in temporary or profile app-data folders, and
  outbound traffic from the same process while network recording is active.
  The correlation is supporting evidence only; it does not prove that the
  process created or sent those files.
- Windows process-tree and tunnel checks flag suspicious shell launches and
  traffic to known tunneling-domain suffixes. Domain correlation is unavailable
  while the network recorder is stopped; process-tree checks continue.
- Windows also correlates a newly connected USB HID device with a shell launch
  or a burst of executable/script files in user folders during the following
  15 seconds. These are heuristic alerts, not proof of BadUSB activity.
- Process-tree, tunnel, and HID alerts use the configured warning-tier
  responses when a process was identified. The Alert-only and Balanced presets
  only notify; Strict freezes the process. A custom warning policy can also
  block a user-writable executable's network access.
- Confirmed direct bait reads are frozen immediately, regardless of the
  warning-tier preset. Recognized antivirus scanner-only passes retain their
  existing scanner handling.
- Optional Telegram notifications; credentials are read only from environment
  variables and are never stored in the repository.

## Build

Build the Windows executable from the repository root:

```powershell
go build -o trapwire.exe ./cmd/aba
```

Run the Go tests and static checks with:

```powershell
go test ./...
go vet ./...
```

## Telegram notifications (optional)

Set both environment variables in the process environment before starting the
TrapWire service or CLI. Do not put bot credentials in source files or commit
them to Git.

```powershell
$env:TRAPWIRE_TG_TOKEN = "<your-bot-token>"
$env:TRAPWIRE_TG_CHAT_ID = "<your-chat-id>"
```

The `notify --demo` command previews an alert and, when Telegram is configured,
sends that test notification to the configured chat.

## Safe simulation

Run `.\scripts\simulate-safe-privacy-notification.ps1` to create and remove
three text-only dummy files, then show TrapWire's demo alert. It does not
install hooks or capture the screen. Telegram is disabled for the demo unless
`-SendTelegram` is explicitly supplied; use `-DryRun` to test only the
temporary-file portion.

Run `.\scripts\simulate-safe-process-hid-burst.ps1` to create temporary,
text-only files with executable/script extensions and run the harmless command
`cmd.exe /c echo TrapWire safe simulation`. The fake `ngrok.exe` is never
launched, and the script makes no network connection or input-hook changes.

## Bahasa antarmuka

Bahasa notifikasi mengikuti preferensi tampilan. Atur Bahasa Indonesia dari
CLI dengan:

```powershell
.\trapwire.exe display language id
```

Gunakan `system` untuk kembali mengikuti bahasa sistem.

## Design

The terminal UI follows the warm, high-contrast palette and typography notes in
[DESIGN.md](DESIGN.md). Display branding is TrapWire; the original project and
its authors remain credited below.

## Credits and license

TrapWire is a fork based on **A Better Antivirus**, originally created by
**vulnix0x4**. The original [LICENSE](LICENSE) is retained unchanged; this
project is distributed under **GPL-3.0**. The upstream app license is provided
separately in [LICENSE-APP.md](LICENSE-APP.md).
