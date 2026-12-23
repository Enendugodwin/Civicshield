# Deploying AVDS agents on Linux and Windows hosts

The agent is a standalone Python package (`avds_agent/`) that only needs Python
3.10+ and `cryptography`. It connects **outbound over HTTPS** to CivicShield,
uses a per-agent Ed25519 identity, and accepts only typed, policy-allowed jobs.
No inbound port is opened on managed hosts.

## 1. Create an enrollment token in CivicShield

Open **AVDS Agents → Enroll new agent**, pick a name/group/TTL, and copy the
one-time token (`avds_enroll_...`). Tokens expire quickly (default 15 min) and
are single-use by default.

## 2. Linux host (systemd)

Copy the `avds_agent/` package and `deploy/agent/install-linux.sh` to the host
(or clone the repo), then run as root:

```bash
sudo ./deploy/agent/install-linux.sh \
  --api https://civicshield.example.com \
  --token avds_enroll_... \
  --name plant-ubuntu-01 --group plant
```

The installer:
1. Creates a restricted system user `civicshield-avds` and `/opt/civicshield-avds`.
2. Creates a Python venv and installs the agent's dependency (`cryptography`).
3. Enrolls the agent (the generated private key is stored in the 0700 state dir
   `/var/lib/civicshield-avds/identity.json`).
4. Installs and starts the hardened systemd unit `civicshield-avds.service`
   (`NoNewPrivileges`, `ProtectSystem=strict`, `ReadWritePaths` limited to state).
5. Reports status with `systemctl status civicshield-avds`.

For a safe demo without touching host state, add `--simulate` (simulated
platform; uses the same protocol and verification path).

Uninstall through the controlled script: `sudo ./deploy/agent/install-linux.sh --uninstall`.
For production uninstall from the GUI, use **AVDS Agents → agent → Uninstall**
(admin-approved `AGENT_UNINSTALL` job; removes state and revokes credentials).

## 3. Windows host (Scheduled Task at startup)

Run PowerShell **as Administrator** from the repository (or a folder containing
`avds_agent/`):

```powershell
.\deploy\agent\install-windows.ps1 `
  -Api https://civicshield.example.com `
  -Token avds_enroll_... `
  -Name plant-win-01 -Group plant
```

The installer:
1. Copies `avds_agent/` to `C:\Program Files\CivicShield\AVDS` and creates a venv.
2. Enrolls the agent (state under `C:\ProgramData\CivicShield\AVDS`, ACL-restricted
   to Administrators + SYSTEM).
3. Registers a `SYSTEM` Scheduled Task `CivicShieldAVDS` that runs at startup via
   `pythonw.exe` (hidden), restarts on failure, and keeps running between boots.
4. Use `-Simulate` for a demo agent with no host changes.

Uninstall: `.\deploy\agent\install-windows.ps1 -Uninstall` (removes task and install
dir) or the GUI controlled uninstall.

## 4. Verify in CivicShield

In **AVDS Agents** the agent should appear **online** with OS/arch, version,
enabled modules and last heartbeat. Click **Inspect** to:

- bind it to a CivicShield asset (or rely on hostname auto-match),
- request **Collect evidence & run detection** (feeds assets, assessments,
  findings and recovery readiness),
- change approved config/modules, request policy refresh/restart,
- stage signed upgrades/rollbacks and view telemetry/history.

## Least privilege notes

- The core runs as `civicshield-avds` (Linux) / SYSTEM task (Windows) and
  performs read-only inventory/evidence collection by default.
- Privileged enforcement (`enforce.host` → `POLICY_APPLY`) is disabled by
  default, requires admin approval per job, and only accepts the allowlisted
  action IDs in `avds_agent/spec.py` (the MVP helper journals applied flags;
  native adapters can be added behind `PrivilegedHelper`).
- `update.self` (signed upgrades/rollback/restart/uninstall) is enabled by
  default and can be disabled per agent in the GUI.
