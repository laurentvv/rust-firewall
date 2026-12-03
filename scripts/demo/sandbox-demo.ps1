# Runs INSIDE Windows Sandbox (see record-demo.ps1). Starts rust-firewall on a clean
# machine, drives its window through UI Automation, triggers a few blocked connections
# and saves frames to C:\out\frames for make-gif.py. Nothing here touches the host.
$ErrorActionPreference = 'Continue'
$out = 'C:\out'
$frames = Join-Path $out 'frames'
Remove-Item $frames -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force $frames | Out-Null
Start-Transcript (Join-Path $out 'guest.log') | Out-Null

Add-Type -AssemblyName System.Drawing, System.Windows.Forms, UIAutomationClient, UIAutomationTypes
Add-Type @'
using System; using System.Runtime.InteropServices;
public static class W {
  [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
  [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
  [DllImport("user32.dll")] public static extern bool GetCursorPos(out POINT p);
  [DllImport("user32.dll")] public static extern void mouse_event(uint f, int dx, int dy, uint d, UIntPtr e);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr FindWindow(string cls, string title);
  [DllImport("dwmapi.dll")] public static extern int DwmGetWindowAttribute(IntPtr h, int attr, out RECT r, int size);
  public struct POINT { public int X, Y; }
  public struct RECT { public int L, T, R, B; }
}
'@
[W]::SetProcessDPIAware() | Out-Null

function Done([string]$status) {
  Stop-Transcript | Out-Null
  $status | Set-Content "$out\done.txt"
  Stop-Computer -Force
  exit
}
function Save-Screen([string]$file) {
  $b = [System.Windows.Forms.SystemInformation]::VirtualScreen
  $bmp = New-Object System.Drawing.Bitmap $b.Width, $b.Height
  $g = [System.Drawing.Graphics]::FromImage($bmp)
  $g.CopyFromScreen($b.X, $b.Y, 0, 0, $bmp.Size)
  $g.Dispose()
  $bmp.Save($file)
  $bmp.Dispose()
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
"elevated: $isAdmin"

# 1. A believable, clean configuration (the sandbox has no personal data).
$cfgDir = Join-Path $env:APPDATA 'rust-firewall'
New-Item -ItemType Directory -Force $cfgDir | Out-Null
$apps = @(
  @('C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe', 'allow'),
  @('C:\Windows\System32\svchost.exe', 'allow'),
  @('C:\Windows\System32\mstsc.exe', 'block'),
  @('C:\Windows\System32\notepad.exe', 'block'),
  # Background Windows processes of the sandbox, allowed so that they stay out of the demo.
  @('C:\Windows\SystemApps\MicrosoftWindows.Client.CBS_cw5n1h2txyewy\SearchHost.exe', 'allow'),
  @('C:\Windows\SystemApps\Microsoft.Windows.StartMenuExperienceHost_cw5n1h2txyewy\StartMenuExperienceHost.exe', 'allow'),
  @('C:\Windows\System32\wermgr.exe', 'allow'),
  @('C:\Windows\System32\WerFault.exe', 'allow')
)
$toml = "autostart_initialized = true`n"
foreach ($a in $apps) {
  if (Test-Path $a[0]) {
    $toml += "`n[[apps]]`npath = '$($a[0])'`ndisplay_name = '$(Split-Path $a[0] -Leaf)'`nenabled = true`naction = '$($a[1])'`ncomment = ''`n"
  }
}
Set-Content (Join-Path $cfgDir 'config.toml') $toml -Encoding UTF8

# 2. Start the application and find its window.
New-Item -ItemType Directory -Force C:\demo-run | Out-Null
Copy-Item C:\app\rust-firewall.exe C:\demo-run -Force
Start-Process C:\demo-run\rust-firewall.exe
$hwnd = [IntPtr]::Zero
for ($i = 0; $i -lt 80 -and $hwnd -eq [IntPtr]::Zero; $i++) {
  Start-Sleep -Milliseconds 500
  $hwnd = [W]::FindWindow([NullString]::Value, 'rust-firewall')
}
Get-Process | Select-Object Name, MainWindowTitle | Out-String | Set-Content "$out\processes.txt"
if ($hwnd -eq [IntPtr]::Zero) { 'window not found'; Save-Screen "$out\screen-fail.png"; Done 'fail' }
# Let the background noise of a fresh Windows settle, then dismiss whatever it raised.
Start-Sleep -Seconds 25
[System.Windows.Forms.SendKeys]::SendWait('{ESC}')
Start-Sleep -Seconds 2
Save-Screen "$out\screen.png"

function Window-Rect {
  $r = New-Object W+RECT
  if ([W]::DwmGetWindowAttribute($hwnd, 9, [ref]$r, 16) -ne 0) { return $null }
  return $r
}
# The window's controls are not exposed through UI Automation, so clicks use positions
# relative to the window's top-left corner (layout of the 1040x710 default window).
function Click-Rel([int]$dx, [int]$dy) {
  $r = Window-Rect
  $x = $r.L + $dx; $y = $r.T + $dy
  $pt = New-Object W+POINT; [W]::GetCursorPos([ref]$pt) | Out-Null
  for ($s = 1; $s -le 8; $s++) {
    [W]::SetCursorPos([int]($pt.X + ($x - $pt.X) * $s / 8), [int]($pt.Y + ($y - $pt.Y) * $s / 8)) | Out-Null
    Start-Sleep -Milliseconds 15
  }
  Start-Sleep -Milliseconds 60
  [W]::mouse_event(2, 0, 0, 0, [UIntPtr]::Zero); Start-Sleep -Milliseconds 40; [W]::mouse_event(4, 0, 0, 0, [UIntPtr]::Zero)
}
function Send-Esc { [System.Windows.Forms.SendKeys]::SendWait('{ESC}') }
function Hidden([string]$exe, [string[]]$arguments) {
  if (-not (Test-Path $exe)) { "missing: $exe"; return }
  $p = Start-Process $exe -ArgumentList $arguments -WindowStyle Hidden -PassThru
  "started $exe pid $($p.Id) at $([DateTime]::Now.ToString('HH:mm:ss'))"
}

# 3. Timeline (ms): each step runs once its time has passed; frames are saved in between.
$sys = "$env:SystemRoot\System32"
# Positions are relative to the window's top-left corner (see Click-Rel).
$steps = @(
  @{ t = 1500; a = { Click-Rel 146 138 } },                      # sort by application
  @{ t = 3000; a = { Click-Rel 146 138 } },                      # ... descending
  @{ t = 4500; a = { Click-Rel 136 74 } },                       # Rules tab
  @{ t = 6300; a = { Click-Rel 54 74 } },                        # back to Applications
  @{ t = 7500; a = { Hidden "$sys\ftp.exe" @('-A', 'ftp.gnu.org') } },
  @{ t = 8500; a = { Hidden "$sys\curl.exe" @('-s', '--max-time', '8', 'https://ftp.gnu.org') } },
  @{ t = 9500; a = { Hidden "$sys\WindowsPowerShell\v1.0\powershell.exe" @('-NoProfile', '-Command', "(New-Object Net.Sockets.TcpClient).Connect('ftp.gnu.org', 443)") } },
  @{ t = 12500; a = { Click-Rel 722 318 } },                     # Allow the first application
  @{ t = 14000; a = { Click-Rel 227 443 } },                     # Block all the others
  @{ t = 15500; a = { Click-Rel 298 74 } },                      # Log tab
  @{ t = 17500; a = { Click-Rel 360 74 } },                      # Settings tab
  @{ t = 19000; a = { Click-Rel 153 107 } },                     # Francais
  @{ t = 21000; a = { Click-Rel 88 107 } },                      # English
  @{ t = 22500; a = { Click-Rel 54 74 } }                        # Applications tab
)
$endMs = 24000
$index = @('frame,ms,cx,cy,l,t,w,h')
$sw = [Diagnostics.Stopwatch]::StartNew()
$next = 0; $n = 0
while ($sw.ElapsedMilliseconds -lt $endMs) {
  while ($next -lt $steps.Count -and $steps[$next].t -le $sw.ElapsedMilliseconds) { & $steps[$next].a; $next++ }
  $r = Window-Rect
  if ($r) { $l = $r.L; $t = $r.T; $w = $r.R - $r.L; $h = $r.B - $r.T } else { $w = 0; $h = 0 }
  if ($w -gt 100 -and $h -gt 100) {
    $bmp = New-Object System.Drawing.Bitmap $w, $h
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.CopyFromScreen($l, $t, 0, 0, $bmp.Size)
    $g.Dispose()
    $name = '{0:D4}.png' -f $n
    $bmp.Save((Join-Path $frames $name), [System.Drawing.Imaging.ImageFormat]::Png)
    $bmp.Dispose()
    $pt = New-Object W+POINT; [W]::GetCursorPos([ref]$pt) | Out-Null
    $index += "$name,$($sw.ElapsedMilliseconds),$($pt.X),$($pt.Y),$l,$t,$w,$h"
    $n++
  }
  Start-Sleep -Milliseconds 60
}
$index | Set-Content (Join-Path $out 'frames.csv')
"frames: $n"
Done 'ok'
