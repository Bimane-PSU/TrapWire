[CmdletBinding()]
param(
    [string]$TrapWirePath = (Join-Path $PSScriptRoot '..\trapwire.exe'),
    [switch]$SendTelegram,
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$simulationDir = $null

try {
    $simulationDir = Join-Path ([System.IO.Path]::GetTempPath()) ('trapwire-safe-sim-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $simulationDir | Out-Null
    foreach ($name in @('dummy-1.png', 'dummy-2.png', 'dummy-3.png')) {
        [System.IO.File]::WriteAllText(
            (Join-Path $simulationDir $name),
            'TrapWire safe simulation placeholder; this is not image data.'
        )
    }
    Write-Output 'Created three temporary text placeholders; no keyboard hook or screen capture was performed.'
    Remove-Item -LiteralPath $simulationDir -Recurse -Force
    $simulationDir = $null

    if ($DryRun) {
        return
    }
    if (-not (Test-Path -LiteralPath $TrapWirePath -PathType Leaf)) {
        throw "TrapWire executable not found: $TrapWirePath"
    }
    $TrapWirePath = (Resolve-Path -LiteralPath $TrapWirePath).Path

    $oldToken = [Environment]::GetEnvironmentVariable('TRAPWIRE_TG_TOKEN', 'Process')
    $oldChatID = [Environment]::GetEnvironmentVariable('TRAPWIRE_TG_CHAT_ID', 'Process')
    if ($SendTelegram) {
        if ([string]::IsNullOrWhiteSpace($oldToken) -or [string]::IsNullOrWhiteSpace($oldChatID)) {
            throw 'Set TRAPWIRE_TG_TOKEN and TRAPWIRE_TG_CHAT_ID before using -SendTelegram.'
        }
    } else {
        [Environment]::SetEnvironmentVariable('TRAPWIRE_TG_TOKEN', $null, 'Process')
        [Environment]::SetEnvironmentVariable('TRAPWIRE_TG_CHAT_ID', $null, 'Process')
    }

    try {
        & $TrapWirePath notify --demo
        if ($LASTEXITCODE -ne 0) {
            throw "TrapWire demo exited with code $LASTEXITCODE."
        }
    } finally {
        if (-not $SendTelegram) {
            [Environment]::SetEnvironmentVariable('TRAPWIRE_TG_TOKEN', $oldToken, 'Process')
            [Environment]::SetEnvironmentVariable('TRAPWIRE_TG_CHAT_ID', $oldChatID, 'Process')
        }
    }
} finally {
    if ($simulationDir -and (Test-Path -LiteralPath $simulationDir)) {
        Remove-Item -LiteralPath $simulationDir -Recurse -Force
    }
}
