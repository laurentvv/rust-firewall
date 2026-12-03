# Local checks, run before every push (there is no CI on GitHub on purpose):
# lints, unit tests and the release build, stopping at the first failure.
$ErrorActionPreference = 'Stop'
Set-Location (Resolve-Path (Join-Path $PSScriptRoot '..'))

function Step([string]$name, [scriptblock]$command) {
  Write-Host "== $name" -ForegroundColor Cyan
  & $command
  if ($LASTEXITCODE -ne 0) { throw "$name failed" }
}

Step 'clippy'  { cargo clippy --workspace --all-targets -- -D warnings }
Step 'tests'   { cargo test --workspace }
Step 'release' { cargo build --release --workspace }
Write-Host 'All checks passed.' -ForegroundColor Green
