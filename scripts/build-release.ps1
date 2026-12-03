# Builds the release artifacts into dist\: the portable executables, the MSI installer
# and SHA256SUMS.txt. Requires the Rust toolchain and the WiX CLI
# (dotnet tool install --global wix).
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Set-Location $root

$version = (Select-String -Path Cargo.toml -Pattern '^version\s*=\s*"([^"]+)"' | Select-Object -First 1).Matches.Groups[1].Value
Write-Host "Building rust-firewall $version"

cargo build --release --workspace
if ($LASTEXITCODE -ne 0) { throw 'cargo build failed' }

$dist = Join-Path $root 'dist'
Remove-Item $dist -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force $dist | Out-Null
$bin = Join-Path $root 'target\release'
Copy-Item "$bin\rust-firewall.exe", "$bin\rust-firewall-cli.exe" $dist

$msi = Join-Path $dist "rust-firewall-$version-x64.msi"
wix build -arch x64 -d Version=$version -d BinDir=$bin -d LicenseFile=$root\LICENSE `
  -o $msi (Join-Path $root 'installer\rust-firewall.wxs')
if ($LASTEXITCODE -ne 0) { throw 'wix build failed' }
Remove-Item (Join-Path $dist '*.wixpdb') -ErrorAction SilentlyContinue

# LF line endings and "hash  name" lines: the file also works with `sha256sum -c`.
$sums = Get-ChildItem $dist -File | Where-Object Name -ne 'SHA256SUMS.txt' | ForEach-Object {
  '{0}  {1}' -f (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower(), $_.Name
}
[IO.File]::WriteAllText((Join-Path $dist 'SHA256SUMS.txt'), (($sums -join "`n") + "`n"))

Get-ChildItem $dist | Select-Object Name, @{n = 'MiB'; e = { [math]::Round($_.Length / 1MB, 2) } }
