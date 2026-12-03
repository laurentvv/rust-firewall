# Runs INSIDE Windows Sandbox (see ..\test-msi.ps1): installs the MSI, checks the result,
# enables the firewall, uninstalls and checks that nothing is left behind.
$out = 'C:\out'
Start-Transcript "$out\msi-test.log" | Out-Null
$msi = (Get-ChildItem C:\dist -Filter *.msi | Select-Object -First 1).FullName
$dir = 'C:\Program Files\rust-firewall'
$cli = "$dir\rust-firewall-cli.exe"
function Check([string]$what, [bool]$ok) { '{0,-58} {1}' -f $what, $(if ($ok) { 'OK' } else { 'FAIL' }) }
function Filters { (& $script:probe status --json | ConvertFrom-Json).wfp_filters }

"== install: $msi"
$p = Start-Process msiexec -ArgumentList "/i `"$msi`" /qn /l*v $out\install.log" -Wait -PassThru
Check 'msiexec /i exit code 0' ($p.ExitCode -eq 0)
Check 'GUI exe installed' (Test-Path "$dir\rust-firewall.exe")
Check 'CLI exe installed' (Test-Path $cli)
Check 'LICENSE installed' (Test-Path "$dir\LICENSE.txt")
Check 'Start Menu shortcut' (Test-Path "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\rust-firewall\rust-firewall.lnk")
Check 'CLI directory on the system PATH' (([Environment]::GetEnvironmentVariable('Path', 'Machine')) -like "*$dir*")
Start-Sleep -Seconds 15
Check 'application launched after install' ([bool](Get-Process rust-firewall -ErrorAction SilentlyContinue))
$probe = $cli
Check 'filters active after launch (applied at startup)' ((Filters) -gt 0)
Check 'startup task registered by first run' ($null -ne (schtasks /Query /TN rust-firewall 2>$null | Select-String 'rust-firewall'))
"filters before uninstall: $(Filters)"

"== uninstall"
$p = Start-Process msiexec -ArgumentList "/x `"$msi`" /qn /l*v $out\uninstall.log" -Wait -PassThru
Check 'msiexec /x exit code 0' ($p.ExitCode -eq 0)
Start-Sleep -Seconds 3
Check 'install folder removed' (-not (Test-Path "$dir\rust-firewall.exe"))
Check 'application not running' (-not (Get-Process rust-firewall -ErrorAction SilentlyContinue))
$probe = 'C:\dist\rust-firewall-cli.exe'
Check 'no firewall filter left (network restored)' ((Filters) -eq 0)
Check 'startup task removed' ($null -eq (schtasks /Query /TN rust-firewall 2>$null | Select-String 'rust-firewall'))
Stop-Transcript | Out-Null
'ok' | Set-Content "$out\done.txt"
Stop-Computer -Force
