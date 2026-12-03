<#
.SYNOPSIS
    Installs secret-broker into Program Files, where changing it needs administrator rights.

.DESCRIPTION
    Copies a Python installation, the pinned dependencies and the scripts to $Target and adds $Target\bin to the machine PATH.
    Run it as the user who uses the broker; it asks for elevation itself. Run again to update.
    -Python must point to an installation in a folder that only administrators can change.
    -Stage builds into a folder without elevation, PATH or shortcuts (used to test the installer).
#>
param(
    [string]$Python = 'C:\Python313',
    [string]$Target = (Join-Path $env:ProgramFiles 'MagicSecretBroker'),
    [string]$UserProfile = $env:USERPROFILE,
    [switch]$Stage,
    [switch]$Elevated
)
$ErrorActionPreference = 'Stop'

function Assert-Native([string]$What) { if ($LASTEXITCODE) { throw "$What failed: $LASTEXITCODE" } }

# By SID: the group's name is translated on non-English Windows.
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.SecurityIdentifier]'S-1-5-32-544')
if (-not $Stage -and -not $admin) {
    if ($Elevated) { throw 'Administrator rights were not granted.' }
    $list = "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Python `"$Python`" -Target `"$Target`" -UserProfile `"$UserProfile`" -Elevated"
    $p = Start-Process "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Verb RunAs -ArgumentList $list -Wait -PassThru
    exit $p.ExitCode
}
if (-not $Stage) { Start-Transcript (Join-Path $env:ProgramData 'MagicSecretBroker-install.log') -Force | Out-Null }

$writers = (Get-Acl $Python).Access | Where-Object {
    $_.AccessControlType -eq 'Allow' -and ($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]'WriteData,AppendData,Delete') -and
    $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -notin 'S-1-5-18', 'S-1-5-32-544', 'S-1-3-0',
        'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
}
if ($writers) { throw "$Python can be changed by $($writers.IdentityReference -join ', '); choose a Python that only administrators can change." }

function Stop-Broker {
    if ($Stage) { return }
    Get-CimInstance Win32_Process -Filter "Name like 'python%'" |
        Where-Object { $_.CommandLine -match 'secret_broker\.py"?\s+tray' -or "$($_.ExecutablePath)" -like "$Target\*" -or "$($_.ExecutablePath)" -like "$Target.old*\*" } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
}

$new = "$Target.new"
if (Test-Path $new) { Remove-Item $new -Recurse -Force }
New-Item -ItemType Directory -Force "$new\app", "$new\bin" | Out-Null
robocopy $Python "$new\python" /E /NFL /NDL /NJH /NJS /XD __pycache__ site-packages Scripts Doc | Out-Null
if ($LASTEXITCODE -ge 8) { throw "robocopy failed: $LASTEXITCODE" }

$py = "$new\python\python.exe"
& $py -E -s -m ensurepip --default-pip | Out-Null
Assert-Native 'ensurepip'
& $py -E -s -m pip install --disable-pip-version-check --no-cache-dir --only-binary :all: --require-hashes -r "$PSScriptRoot\requirements.txt" | Out-Null
Assert-Native 'pip'
Copy-Item "$PSScriptRoot\*.py" "$new\app"

# A native launcher: a shell script would need bash and breaks the chain of parent processes in Git Bash.
$make = @'
import io, sys, zipfile
from pathlib import Path
new, target = Path(sys.argv[1]), sys.argv[2]
stub = (new / "python/Lib/site-packages/pip/_vendor/distlib/t64.exe").read_bytes()
app = str(Path(target) / "app")
main = f"import sys; sys.path.insert(0, {app!r}); import secret_broker; sys.exit(secret_broker.main())"
buf = io.BytesIO()
with zipfile.ZipFile(buf, "w") as z:
    z.writestr("__main__.py", main)
python = str(Path(target) / "python" / "python.exe")
shebang = '#!"' + python + '" -E -s' + chr(13) + chr(10)
(new / "bin/secret-broker.exe").write_bytes(stub + shebang.encode() + buf.getvalue())
'@
$make | & $py -E -s - $new $Target
Assert-Native 'launcher'
& $py -E -s -m compileall -q "$new\app"
Assert-Native 'compileall'

# A fresh name each time: files of a tray that has just been stopped may stay locked for a while.
$old = "$Target.old-$(Get-Date -Format yyyyMMddHHmmss)"
Stop-Broker
if (Test-Path $Target) { Rename-Item $Target (Split-Path $old -Leaf) }
Rename-Item $new (Split-Path $Target -Leaf)
# Any command may have started the old tray again while the files were being swapped.
Stop-Broker
Start-Sleep 1
Get-ChildItem (Split-Path $Target) -Directory -Filter "$(Split-Path $Target -Leaf).old*" |
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
if ($Stage) { return }

$bin = "$Target\bin"
$key = (Get-Item 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment')
$path = $key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
if (($path -split ';') -notcontains $bin) {
    Set-ItemProperty $key.PSPath Path "$bin;$path" -Type ExpandString
}

# Programs already running keep the old PATH, so the former shims must reach the new broker too.
$local = Join-Path $UserProfile '.local\bin'
New-Item -ItemType Directory -Force $local | Out-Null
$posix = '/' + $bin.Substring(0, 1).ToLower() + $bin.Substring(2).Replace('\', '/')
[IO.File]::WriteAllText((Join-Path $local 'secret-broker'), "#!/bin/sh`nexec `"$posix/secret-broker.exe`" `"`$@`"`n")
[IO.File]::WriteAllText((Join-Path $local 'secret-broker.cmd'), "@`"$bin\secret-broker.exe`" %*`r`n")

$oldLnk = Join-Path $UserProfile 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\secret-broker tray.lnk'
if (Test-Path $oldLnk) { Remove-Item $oldLnk }
$lnk = (New-Object -ComObject WScript.Shell).CreateShortcut((Join-Path ([Environment]::GetFolderPath('CommonStartup')) 'secret-broker tray.lnk'))
$lnk.TargetPath = "$Target\python\pythonw.exe"
$lnk.Arguments = "-E -s `"$Target\app\secret_broker.py`" tray"
$lnk.Save()
Write-Host "Installed to $Target"
Write-Host "Claude Code hook: `"$Target\python\python.exe`" -E -s `"$Target\app\secret_broker.py`" guard-hook"
