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
