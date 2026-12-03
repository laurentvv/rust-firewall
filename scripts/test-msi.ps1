# Tests dist\*.msi in Windows Sandbox (a clean, disposable machine): install, launch,
# uninstall, and verifies that the uninstall leaves no filter behind. Run
# scripts\build-release.ps1 first. Results: target\msi-test-out\msi-test.log.
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$outDir = Join-Path $root 'target\msi-test-out'
Remove-Item $outDir -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force $outDir | Out-Null
# An older MSI in target\old, if any, is installed first to test the upgrade path.
$oldDir = Join-Path $root 'target\old'
New-Item -ItemType Directory -Force $oldDir | Out-Null
$wsb = Join-Path $root 'target\msi-test.wsb'
@"
<Configuration>
  <Networking>Default</Networking>
  <MappedFolders>
    <MappedFolder><HostFolder>$root\dist</HostFolder><SandboxFolder>C:\dist</SandboxFolder><ReadOnly>true</ReadOnly></MappedFolder>
    <MappedFolder><HostFolder>$oldDir</HostFolder><SandboxFolder>C:\old</SandboxFolder><ReadOnly>true</ReadOnly></MappedFolder>
    <MappedFolder><HostFolder>$root\scripts\demo</HostFolder><SandboxFolder>C:\demo-scripts</SandboxFolder><ReadOnly>true</ReadOnly></MappedFolder>
    <MappedFolder><HostFolder>$outDir</HostFolder><SandboxFolder>C:\out</SandboxFolder><ReadOnly>false</ReadOnly></MappedFolder>
  </MappedFolders>
  <LogonCommand><Command>powershell -ExecutionPolicy Bypass -File C:\demo-scripts\sandbox-msi-test.ps1</Command></LogonCommand>
</Configuration>
"@ | Set-Content $wsb -Encoding UTF8
Start-Process WindowsSandbox.exe $wsb
$done = Join-Path $outDir 'done.txt'
$deadline = (Get-Date).AddMinutes(6)
while (-not (Test-Path $done) -and (Get-Date) -lt $deadline) { Start-Sleep 2 }
if (-not (Test-Path $done)) { throw 'The sandbox did not finish in time.' }
Get-Content (Join-Path $outDir 'msi-test.log') | Where-Object { $_ -match ' (OK|FAIL)$|^==|^filters|^installed' }
