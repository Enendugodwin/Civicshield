# Oracle Cloud Always Free provisioning (CivicShield)

`oci_sdk_always_free.py` provisions the minimum Always Free setup in the
tenancy's home region and retries launching a free-eligible instance until
capacity is available.

What it creates (idempotent):

- VCN `civicshield-vcn` (`10.0.0.0/16`, DNS enabled)
- Internet Gateway `civicshield-igw` + default route `0.0.0.0/0 -> IGW`
- Public subnet `civicshield-subnet` (`10.0.0.0/24`)
- Security list ingress TCP 22 (SSH) and 8080 (CivicShield web)

Launch rotation (one attempt per pass to avoid OCI launch throttling):

1. `VM.Standard.A1.Flex` — 1 OCPU / 6 GB (Ubuntu 24.04 arm64)
2. `VM.Standard.E2.1.Micro` — Always Free AMD micro (Ubuntu 24.04 x86_64)
3. `VM.Standard.A1.Flex` — 2 OCPU / 12 GB (Ubuntu 24.04 arm64)

No paid shapes, extra block volumes, or non-home-region resources are used.
"Out of host capacity" is temporary; the script backs off from 5 minutes up to
30 minutes and exits on success or a non-retryable error (quota/auth).

## Prerequisites

```bash
python -m venv ~/oci-venv
~/oci-venv/bin/pip install oci
# Configure ~/.oci/config with an API key (Oracle Console -> Profile ->
#   My profile -> Tokens and keys -> Add API key). Needs Compute + Network perms.
```

## Run

```bash
# Create/verify the network only
python deploy/oracle/oci_sdk_always_free.py --setup-only

# One launch pass (prints capacity result)
python deploy/oracle/oci_sdk_always_free.py --once

# Keep retrying in the foreground / under nohup / tmux
python deploy/oracle/oci_sdk_always_free.py --ssh-key ~/.ssh/oracle_civicshield.pub
```

State/logs on Linux/macOS/Windows:

- `~/.oci/civicshield-oracle.log` — attempt log
- `~/.oci/civicshield-instance.json` — instance id, shape, public IP on success
- `~/.oci/civicshield-oracle-STOP` — written on non-retryable error

On Windows, run it hidden and detached from PowerShell:

```powershell
$py = "$env:TEMP\opencode\oci-venv\Scripts\python.exe"
Start-Process -FilePath $py `
  -ArgumentList "C:\Users\user\Metaproject\civicshield\deploy\oracle\oci_sdk_always_free.py" `
  -WorkingDirectory "C:\Users\user\Metaproject\civicshield" -WindowStyle Hidden
Get-Content "$env:USERPROFILE\.oci\civicshield-oracle.log" -Tail 20
```

`always_free_up.py` is a CLI-based alternative (`oci` CLI must be installed).

## After the instance is RUNNING

```bash
IP=$(python -c "import json,os;print(json.load(open(os.path.expanduser('~/.oci/civicshield-instance.json')))['public_ip'])")
ssh -i ~/.ssh/oracle_civicshield ubuntu@$IP      # Oracle Linux image: opc@$IP
```

Then follow `docs/DEPLOY_ORACLE_VPS.md`:

```bash
sudo apt-get update && sudo apt-get install -y docker.io docker-compose-v2 git   # Ubuntu
# or for Oracle Linux: sudo dnf install -y dnf-plugins-core && add docker-ce repo
cd civicshield
cp .env.docker.example .env
docker compose up -d --build
curl http://127.0.0.1:8080/api/health
```

Open `http://<public-ip>:8080`. Optionally point a reverse proxy (Caddy) at
`127.0.0.1:8080` after changing `CIVICSHIELD_BIND=127.0.0.1` in `.env`.
