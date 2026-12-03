# Installs the release build into C:\Program Files\rust-firewall, removes the legacy
# Windows service, then starts the application (which applies the blocking at launch and
# registers its own start-with-Windows task on first run). Must run elevated.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$src  = Join-Path $root 'target\release'
$dst  = 'C:\Program Files\rust-firewall'

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script from an elevated PowerShell.'
}

# Legacy service: stop and delete.
if (Get-Service rust-firewall -ErrorAction SilentlyContinue) {
    Stop-Service rust-firewall -Force -ErrorAction SilentlyContinue
    sc.exe delete rust-firewall | Out-Null
}
Get-Process rust-firewall, rust-firewall-service -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep 1
Remove-Item "$dst\rust-firewall-service.exe" -Force -ErrorAction SilentlyContinue
Remove-Item 'HKLM:\SOFTWARE\rust-firewall' -Recurse -Force -ErrorAction SilentlyContinue

New-Item -ItemType Directory -Force $dst | Out-Null
foreach ($f in 'rust-firewall.exe', 'rust-firewall-cli.exe') {
    Copy-Item (Join-Path $src $f) $dst -Force
}

Start-Process "$dst\rust-firewall.exe" -ArgumentList '--minimized'
Write-Host 'Done: service removed, application installed and started.'
