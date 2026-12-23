# CivicShield AVDS agent installer for Windows hosts (Scheduled Task at startup).
# Run PowerShell as Administrator:
#   .\install-windows.ps1 -Api https://civicshield.example.com -Token avds_enroll_... -Name HOSTNAME -Group default
# Uninstall:
#   .\install-windows.ps1 -Uninstall
param(
  [string]$Api = "",
  [string]$Token = "",
  [string]$Name = $env:COMPUTERNAME,
  [string]$Group = "default",
  [string]$StateDir = "$env:ProgramData\CivicShield\AVDS",
  [string]$InstallDir = "$env:ProgramFiles\CivicShield\AVDS",
  [string]$SourceDir = "",
  [switch]$Simulate,
  [switch]$Uninstall
)
$ErrorActionPreference = "Stop"
$TaskName = "CivicShieldAVDS"

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw "Run PowerShell as Administrator."
}

if ($Uninstall) {
  schtasks /End /TN $TaskName 2>$null | Out-Null
  schtasks /Delete /TN $TaskName /F 2>$null | Out-Null
  Start-Process -FilePath "$InstallDir\venv\Scripts\python.exe" -ArgumentList "-m","avds_agent","--state-dir",$StateDir,"run" -WindowStyle Hidden -ErrorAction SilentlyContinue | Out-Null
  Remove-Item -Recurse -Force $InstallDir -ErrorAction SilentlyContinue
  Write-Output "CivicShield AVDS agent task removed. State kept at $StateDir (delete manually if desired)."
  exit 0
}

# If the installer was downloaded from the CivicShield console, connection
# details are embedded next to this script.
$EmbeddedConfig = Join-Path $PSScriptRoot "embedded-config.json"
if (Test-Path $EmbeddedConfig) {
  try {
    $cfg = Get-Content -Path $EmbeddedConfig -Raw | ConvertFrom-Json
    if (-not $Api -and $cfg.api_url) { $Api = [string]$cfg.api_url }
    if (-not $Token -and $cfg.token) { $Token = [string]$cfg.token }
    if (-not $PSBoundParameters.ContainsKey('Name') -and $cfg.name) { $Name = [string]$cfg.name }
    if (-not $PSBoundParameters.ContainsKey('Group') -and $cfg.group) { $Group = [string]$cfg.group }
  } catch { }
}

if (-not $Api) {
  $Api = (Read-Host "CivicShield API URL (e.g. https://84.12.76.63.sslip.io)").Trim()
}
if (-not $Token) {
  $Token = (Read-Host "Enrollment token (avds_enroll_...)").Trim()
}
if (-not $Api -or -not $Token) {
  throw "Usage: .\civicshield-avds-agent-windows-x86_64.exe -Api https://HOST -Token avds_enroll_... [-Name NAME] [-Group GROUP]  (or run without arguments to be prompted)"
}
$Api = $Api.TrimEnd('/')

if (-not $SourceDir) {
  foreach ($cand in @((Join-Path $PSScriptRoot "..\.."), (Join-Path $PSScriptRoot "."), (Join-Path $env:TEMP "civicshield"))) {
    if (Test-Path (Join-Path $cand "avds_agent\__init__.py")) { $SourceDir = (Resolve-Path $cand).Path; break }
  }
}
if (-not $SourceDir -or -not (Test-Path (Join-Path $SourceDir "avds_agent\__init__.py"))) { throw "avds_agent package not found; pass -SourceDir <dir containing avds_agent>" }

$py = (Get-Command python -ErrorAction Stop).Source
New-Item -ItemType Directory -Force -Path $InstallDir, $StateDir | Out-Null
if (Test-Path (Join-Path $InstallDir "avds_agent")) { Remove-Item -Recurse -Force (Join-Path $InstallDir "avds_agent") }
Copy-Item -Recurse (Join-Path $SourceDir "avds_agent") (Join-Path $InstallDir "avds_agent")

$venv = Join-Path $InstallDir "venv"
if (-not (Test-Path (Join-Path $venv "Scripts\python.exe"))) { & $py -m venv $venv }
$vpy = Join-Path $venv "Scripts\python.exe"
& $vpy -m pip install --quiet --upgrade pip
& $vpy -m pip install --quiet -r (Join-Path $InstallDir "avds_agent\requirements.txt")

$simArgs = @()
if ($Simulate) { $simArgs = @("--simulate", "--os", "windows", "--arch", "x86_64", "--hostname", $Name) }
Push-Location $InstallDir
try {
  & $vpy -m avds_agent --state-dir $StateDir enroll --api $Api --token $Token --name $Name --group $Group @simArgs
} finally { Pop-Location }

# Restrict state directory ACL to Administrators + SYSTEM.
$acl = Get-Acl $StateDir
$acl.SetAccessRuleProtection($true, $false)
foreach ($id in @("BUILTIN\Administrators", "NT AUTHORITY\SYSTEM")) {
  $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($id, "FullControl", "ContainerInherit,ObjectInherit", "None", "Allow")
  $acl.AddAccessRule($rule)
}
Set-Acl -Path $StateDir -AclObject $acl

$pythonw = Join-Path $venv "Scripts\pythonw.exe"
$argLine = "-m avds_agent --state-dir `"$StateDir`" run --api `"$Api`" $($simArgs -join ' ')"
$action = New-ScheduledTaskAction -Execute $pythonw -Argument $argLine -WorkingDirectory $InstallDir
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero)
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName $TaskName
Start-Sleep -Seconds 2
Write-Output "CivicShield AVDS agent installed. Task: $TaskName | State: $StateDir"
