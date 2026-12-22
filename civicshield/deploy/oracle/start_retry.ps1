# Starts the Oracle Always Free retry loop if it is not already running.
# Safe to run repeatedly (e.g. from Windows Task Scheduler at logon).
$ErrorActionPreference = "SilentlyContinue"
$venvPy = "C:\Users\user\AppData\Local\Temp\opencode\oci-venv\Scripts\python.exe"
$script = "C:\Users\user\Metaproject\civicshield\deploy\oracle\oci_sdk_always_free.py"
$ociDir = Join-Path $env:USERPROFILE ".oci"
if (-not (Test-Path $venvPy)) { exit 0 }
if (Test-Path (Join-Path $ociDir "civicshield-instance.json")) {
  # Instance already provisioned; nothing to retry.
  exit 0
}
$running = Get-CimInstance Win32_Process -Filter "Name='python.exe'" |
  Where-Object { $_.CommandLine -like "*oci_sdk_always_free.py*" }
if ($running) { exit 0 }
Start-Process -FilePath $venvPy -ArgumentList $script `
  -WorkingDirectory "C:\Users\user\Metaproject\civicshield" -WindowStyle Hidden `
  -RedirectStandardOutput (Join-Path $ociDir "civicshield-retry-stdout.log") `
  -RedirectStandardError (Join-Path $ociDir "civicshield-retry-stderr.log")
