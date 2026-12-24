[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$simulationDir = Join-Path $env:TEMP ("trapwire-safe-sim-" + [guid]::NewGuid().ToString('N'))

try {
    New-Item -ItemType Directory -Path $simulationDir | Out-Null
    foreach ($name in @('dummy.exe', 'dummy.bat', 'dummy.ps1', 'dummy.vbs', 'ngrok.exe')) {
        Set-Content -LiteralPath (Join-Path $simulationDir $name) `
            -Value 'TrapWire safe simulation placeholder; plain text, never executed.' `
            -Encoding Ascii
    }

    Write-Host "Created text-only dummy files in $simulationDir"
    Write-Host 'The fake ngrok.exe is not launched; no network or input hooks are used.'
    Write-Host 'If testing HID correlation, connect a spare USB HID device during this 15-second window.'
    $cmd = Join-Path $env:WINDIR 'System32\cmd.exe'
    Start-Process -FilePath $cmd -ArgumentList '/c echo TrapWire safe simulation' -NoNewWindow -Wait
    Start-Sleep -Seconds 15
}
finally {
    if (Test-Path -LiteralPath $simulationDir) {
        Remove-Item -LiteralPath $simulationDir -Recurse -Force
    }
}
