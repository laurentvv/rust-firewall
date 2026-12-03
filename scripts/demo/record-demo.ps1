# Records docs/demo.gif: runs the release build in Windows Sandbox (a clean machine, so
# no personal paths or applications end up in the recording), then assembles the frames.
# Requires the Windows Sandbox feature, a release build and Python with Pillow.
# Do not touch the Sandbox window while it records.
param([switch]$SkipBuild)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
if (-not $SkipBuild) { Push-Location $root; cargo build --release -p fw-gui; Pop-Location }

$outDir = Join-Path $root 'target\demo-out'
Remove-Item $outDir -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force $outDir | Out-Null

$wsb = Join-Path $root 'target\demo.wsb'
@"
<Configuration>
  <Networking>Default</Networking>
  <MappedFolders>
    <MappedFolder><HostFolder>$root\target\release</HostFolder><SandboxFolder>C:\app</SandboxFolder><ReadOnly>true</ReadOnly></MappedFolder>
    <MappedFolder><HostFolder>$root\scripts\demo</HostFolder><SandboxFolder>C:\demo-scripts</SandboxFolder><ReadOnly>true</ReadOnly></MappedFolder>
    <MappedFolder><HostFolder>$outDir</HostFolder><SandboxFolder>C:\out</SandboxFolder><ReadOnly>false</ReadOnly></MappedFolder>
  </MappedFolders>
  <LogonCommand><Command>powershell -ExecutionPolicy Bypass -File C:\demo-scripts\sandbox-demo.ps1</Command></LogonCommand>
</Configuration>
"@ | Set-Content $wsb -Encoding UTF8

Write-Host 'Starting Windows Sandbox... (leave its window alone until it closes)'
Start-Process WindowsSandbox.exe $wsb
$done = Join-Path $outDir 'done.txt'
$deadline = (Get-Date).AddMinutes(6)
while (-not (Test-Path $done) -and (Get-Date) -lt $deadline) { Start-Sleep 2 }
if (-not (Test-Path $done)) { throw 'The sandbox did not finish in time (see target\demo-out\guest.log).' }

python (Join-Path $PSScriptRoot 'make-gif.py') $outDir (Join-Path $root 'docs\demo.gif')
