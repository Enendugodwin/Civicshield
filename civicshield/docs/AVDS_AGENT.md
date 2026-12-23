# CivicShield AVDS — Centrally Managed Endpoint Agent

AVDS is a long-lived, independently versioned endpoint agent controlled from
the CivicShield GUI. It uses an **outbound-first** design: agents initiate
authenticated HTTPS connections to CivicShield; no inbound ports are needed on
managed Linux or Windows hosts, and the Oracle VPS needs no message broker.

AVDS is an **add-on to CivicShield**: the same agent also assists CivicShield's
core resilience workflow (assets, evidence collection, assessments, findings,
risk and recovery readiness) through the read-only `civicshield.assist`
capability, while AVDS adds centrally managed policy, controlled enforcement,
typed jobs and signed self-updates on top.

```
CivicShield control plane (FastAPI + PostgreSQL 16 via psycopg)
  ├─ /api/avds/*            admin/operator GUI API (roles, audit)
  └─ /api/avds/agent/*      agent protocol (per-agent Ed25519 signatures)
              ▲
              │  outbound HTTPS: heartbeat, signed policy, job poll/result, telemetry
              │
   ┌──────────┴──────────┐        ┌────────────────────┐
   │ avds_agent (Linux)  │  ...   │ avds_agent (Windows)│
   │ lightweight core    │        │ same protocol/model │
   │ + compiled modules  │        └────────────────────┘
   └─────────────────────┘
```

## Repository layout

| Path | Purpose |
|---|---|
| `avds_agent/spec.py` | Shared contract: typed job list, module registry, config schema, version helpers |
| `avds_agent/crypto.py` | Ed25519 canonical-JSON signatures + signed-request helpers |
| `avds_agent/core.py` | Enrollment, signed request transport, heartbeat, policy verify/sync/apply/rollback, job execution, offline buffering |
| `avds_agent/updater.py` | Signed staged self-update, health check, automatic rollback, version rollback |
| `avds_agent/store.py` | Local state with restrictive permissions (0600 files / 0700 dir) |
| `avds_agent/platforms/` | `LinuxPlatform`, `WindowsPlatform`, `SimulatedPlatform`, `PrivilegedHelper` |
| `avds_agent/__main__.py` | CLI: `enroll`, `run`, `status` (also `--simulate`) |
| `backend/app/avds/models.py` | Tables: agents, enrollment tokens, policy bundles, jobs, nonces, releases, rollouts, update history, telemetry |
| `backend/app/avds/service.py` | Control-plane logic: auth, replay protection, signing, jobs/approvals, releases, rollouts |
| `backend/app/avds/router.py` | `/api/avds/*` management + `/api/avds/agent/*` protocol endpoints |
| `frontend/src/pages/AVDSAgents.tsx` | **AVDS Agents** GUI section |
| `backend/tests/test_avds.py` | End-to-end protocol tests using real `AVDSAgent` + simulated platform over the FastAPI app |

## Identity, enrollment and communication security

- **Enrollment tokens** are short-lived (60–3600 s, default 900 s), single-use by
  default, stored only as SHA-256 hashes, and returned once.
- **Per-agent identity:** on enrollment the agent generates its own Ed25519
  keypair locally and submits only its public key. The control plane stores only
  the public key; the private key never leaves the endpoint.
- **Authenticated requests:** every agent request carries
  `X-AVDS-Agent-Id`, `X-AVDS-Timestamp`, `X-AVDS-Nonce`, `X-AVDS-Signature`.
  The signature covers `METHOD\nPATH\nTIMESTAMP\nNONCE\nSHA256(body)`.
- **Replay-resistant:** request timestamps must be within ±300 s and every
  `(agent_id, nonce)` is stored and rejected if reused.
- **Credential rotation:** `POST /api/avds/agent/credentials/rotate` swaps the
  agent public key atomically; the old key stops working immediately.
- **Revocation:** an admin revokes an identity; all agent calls then return 403,
  queued jobs are cancelled, and the agent must re-enroll with a new token.
- **No inbound access:** agents poll over HTTPS (`HttpTransport` refuses plain
  HTTP except localhost development).
- **Intermittent connectivity:** the agent keeps its last verified policy and
  applied state; failed job results are buffered locally and replayed
  idempotently on reconnect. The next successful heartbeat reports
  `reconnected` + disconnected duration.
- **No arbitrary commands:** jobs are a fixed allowlist of typed operations
  (`spec.JOB_TYPES` + `validate_job_params`); unknown jobs or extra parameters
  are rejected. There is no shell/PowerShell/terminal job.

## Policy model and signing

- **Control-plane signing key:** Ed25519 private key from
  `AVDS_SIGNING_KEY_PATH` (or `<CIVICSHIELD_DATA_DIR>/avds_signing_key.pem`;
  auto-generated on first use for local/demo). The private key is never stored
  in the database, returned by the API, or embedded in agents. Back up/mount it
  as a secret in production.
- **Policy bundle** (`avds.policy.v1`): bundle id, agent id, monotonic version,
  issued/expires timestamps, approved configuration, enabled module map,
  allowed jobs, enforcement actions and minimum supported agent version. It is
  signed over canonical JSON and stored in `avds_policy_bundles`.
- **Agent verification:** signature against the pinned control-plane public key,
  schema check, agent-id binding, expiry check, no future-issued timestamp, and
  **downgrade prevention** (version must not be lower than the stored bundle).
  Invalid or expired bundles are rejected and the last verified policy is kept.
- **Configuration changes vs upgrades:** config changes only edit validated
  keys (`heartbeat_interval_seconds`, `poll_interval_seconds`, `log_level`,
  `telemetry_upload`, `enforcement_actions`) and produce a new signed policy.
  Executable changes only arrive through signed releases.

## CivicShield assistance (AVDS as an add-on)

- `civicshield.assist` is a read-only module enabled by default (`EVIDENCE_COLLECTION`
  job). It collects host evidence shaped for CivicShield's `baseline_guard` /
  `vuln_intel` pipeline, including a `collector` block, OS, software inventory,
  optional operator-declared exposure and (for simulated hosts) deterministic
  control-gap fixtures. Missing controls stay absent -> `UNKNOWN`, never invented.
- **Asset binding:** agents auto-link to an existing CivicShield asset when the
  hostname/name matches (on enrollment), or an administrator binds one in the
  GUI (`POST /api/avds/agents/{id}/bind-asset`) or via the agent detail panel.
  Unbound agents report `no_linked_asset` honestly and create nothing.
- When `EVIDENCE_COLLECTION` succeeds for a linked agent, the control plane
  writes the evidence to the asset's `evidence.json` (source `avds-agent`,
  collector version/hostname/agent id) and immediately runs CivicShield's
  detection engine for that asset. Findings, risk scores and assessment results
  then flow into the normal Assessments, Findings & Risk, Attack Paths,
  Remediation and Recovery readiness views. The job result includes a
  `civicshield` block with `asset_id`, assessment run id, outcome counts and
  findings count, and an `avds.assist.evidence_applied` audit event is recorded.
- `INVENTORY_REFRESH` and `VULNERABILITY_ASSESSMENT` continue to provide asset
  inventory and read-only software telemetry; they do not change core records
  unless evidence collection is run.

## Control plane API (GUI)

All management endpoints require authentication headers consistent with the
rest of CivicShield (`X-Role: admin|operator|viewer`, optional `X-User`) and
write audit events to the hash-chained audit log.

| Area | Endpoints |
|---|---|
| Overview | `GET /api/avds/overview` |
| Agents | `GET /api/avds/agents`, `GET /api/avds/agents/{id}`, `POST /api/avds/agents/{id}/bind-asset` (admin), `POST /api/avds/agents/{id}/revoke`, `PATCH /api/avds/agents/{id}/config`, `PATCH /api/avds/agents/{id}/modules`, `POST /api/avds/agents/{id}/policy/refresh`, `POST /api/avds/agents/{id}/restart`, `POST /api/avds/agents/{id}/rollback`, `POST /api/avds/agents/{id}/uninstall`, `GET /api/avds/agents/{id}/telemetry` |
| Enrollment | `POST /api/avds/enrollment-tokens` (admin), `GET /api/avds/enrollment-tokens` (admin) |
| Jobs | `POST /api/avds/agents/{id}/jobs`, `GET /api/avds/jobs`, `GET /api/avds/jobs/{id}`, `POST /api/avds/jobs/{id}/approve|reject|cancel` |
| Releases | `POST /api/avds/releases` (admin), `GET /api/avds/releases`, `GET /api/avds/releases/{id}` |
| Rollouts | `POST /api/avds/rollouts` (admin), `GET /api/avds/rollouts`, `GET /api/avds/rollouts/{id}`, `POST /api/avds/rollouts/{id}/pause|resume|cancel|promote` |
| Updates / errors | `GET /api/avds/updates`, `GET /api/avds/telemetry` |

### Agent protocol endpoints

| Endpoint | Description |
|---|---|
| `POST /api/avds/agent/enroll` | Exchange short-lived token + public key for agent id; returns signing public key |
| `POST /api/avds/agent/heartbeat` | Liveness, version, OS/arch, module support, policy/config versions, reconnect flag |
| `GET /api/avds/agent/policy` | Latest signed policy bundle for this agent |
| `POST /api/avds/agent/jobs/poll` | Lease queued jobs (at-least-once; agent dedupes by job id/idempotency key) |
| `POST /api/avds/agent/jobs/{id}/result` | Idempotent result ACK with typed result payload |
| `POST /api/avds/agent/telemetry` | Bounded log/telemetry events + inventory snapshot |
| `POST /api/avds/agent/credentials/rotate` | Rotate agent public key |
| `GET /api/avds/agent/releases/{id}/manifest` | Signed release manifest |
| `GET /api/avds/agent/releases/{id}/artifact` | Release artifact bytes (SHA-256 verified by agent) |

## Typed jobs

`INVENTORY_REFRESH`, `EVIDENCE_COLLECTION` (CivicShield assistance),
`VULNERABILITY_ASSESSMENT`, `POLICY_SYNC`,
`POLICY_VALIDATE`, `POLICY_APPLY`, `POLICY_VERIFY`, `HEALTH_CHECK`,
`CONFIGURATION_UPDATE`, `AGENT_UPGRADE`, `AGENT_RESTART`, `POLICY_ROLLBACK`,
`AGENT_ROLLBACK`, `AGENT_UNINSTALL`.

- Sensitive jobs (`POLICY_APPLY`, `POLICY_ROLLBACK`, `CONFIGURATION_UPDATE`,
  `AGENT_UPGRADE`, `AGENT_ROLLBACK`, `AGENT_RESTART`, `AGENT_UNINSTALL`) require
  admin approval: operator requests become `pending_approval`; an admin
  approves or rejects. The agent refuses any sensitive job lacking
  `approved=true`.
- Each job must be provided by a module that is enabled in the signed policy
  and compatible with the agent OS/arch/version.
- Job creation supports `idempotency_key`; a repeated key returns the existing
  job. Lease expiry re-queues (`max_attempts=3`); duplicate deliveries are
  safe because the agent caches results per job id/idempotency key.
- The deployment provides a **controlled uninstall** (`AGENT_UNINSTALL`,
  confirm=true, admin approved): the helper removes local state and the control
  plane marks the agent uninstalled and revokes its credentials.

## Modular capabilities

`avds_agent/spec.py::MODULE_REGISTRY` declares for each compiled module:
identifier, version, supported OS/arch, required permissions, dependencies,
available operations, compatibility (min agent version), `can_enforce`,
`requires_approval` and `default_enabled`.

| Module | Ops | Notes |
|---|---|---|
| `civicshield.assist` | `EVIDENCE_COLLECTION` | Read-only evidence feeding CivicShield assets, detection, findings and recovery readiness; enabled by default |
| `core.inventory` | `INVENTORY_REFRESH`, `HEALTH_CHECK` | Read-only; enabled by default |
| `scan.vulnerability` | `VULNERABILITY_ASSESSMENT` | Read-only software version telemetry; enabled by default |
| `policy.agent` | `POLICY_SYNC`, `POLICY_VALIDATE`, `POLICY_VERIFY`, `POLICY_ROLLBACK`, `CONFIGURATION_UPDATE` | Enabled by default |
| `enforce.host` | `POLICY_APPLY` | Privileged helper, `can_enforce=true`; disabled by default |
| `update.self` | `AGENT_UPGRADE`, `AGENT_ROLLBACK`, `AGENT_RESTART`, `AGENT_UNINSTALL` | Signed self-update; enabled by default, can be disabled |

Admins enable/disable known modules per agent in the GUI; dependency integrity
is enforced (cannot enable a module without its dependency, cannot disable a
module still required by an enabled dependent). Unknown modules are rejected;
there is no dynamic plugin installation — executable capabilities only arrive
via signed releases.

## Security boundaries

- **Least privilege:** the agent core and read-only inventory operations run
  unprivileged. Enforcement/update actions go through `PrivilegedHelper`, which
  only accepts the allowlisted action ids (`host.require_mfa`,
  `host.disable_insecure_service`, `host.restrict_remote_admin`). The MVP
  helper records/applies these flags to a restricted state journal rather than
  modifying production firewalls/identity systems; native adapters can be
  added behind the same interface. `enforce.host` is disabled by default and
  requires admin approval for every `POLICY_APPLY`.
- **Credential storage:** agent identity and private key live in the state
  directory with 0600 file / 0700 dir permissions on POSIX (use an ACL-restricted
  directory on Windows; use a dedicated service account). The control plane
  stores only hashes of enrollment tokens and agents' public keys.
- **Compromised control plane:** an attacker cannot run arbitrary commands on
  endpoints — only allowlisted typed jobs for enabled modules, sensitive actions
  need explicit approval recorded in the audit chain, and signed releases with
  pinned keys/hash verification prevent unsigned code execution. Rotate or
  revoke the control-plane signing key and agent identities if compromise is
  suspected.
- **Downgrade/replay:** policy versions are monotonic per agent; update
  manager rejects same/lower versions; request nonces and timestamp windows
  stop replays.
- **Audit:** all management actions and agent job completions write to
  `audit_events` (hash-chained by `governance`). Agent telemetry/logs are stored
  in `avds_telemetry`.

## Self-update manager

`POST /api/avds/releases` creates a versioned release with a signed manifest
(`avds.release.v1`: release id, version, os, arch, sha256, size, compatible
from/to, notes). Artifacts can be supplied as base64; otherwise a deterministic
package descriptor is generated for the demo. The control plane signs manifests
with the external signing key.

The agent's `UpdateManager`:
1. downloads manifest + artifact,
2. verifies the manifest signature against the pinned control-plane public key
   (unsigned/tampered rejected),
3. verifies SHA-256 and size (tampered package rejected),
4. checks OS/arch and compatible `from`/`to` agent version window, and rejects
   same/lower versions,
5. stages the artifact under `versions/<version>/`,
6. activates and runs a health check; on failure it **automatically restores**
   the previous version and reports `rolled_back`,
7. records release history locally; explicit `AGENT_ROLLBACK` switches back to
   the previously installed version (verifying stored slot integrity).

Rollout modes: `single`, `selected`, `group`, `canary` (explicit subset or
auto-picked count), `full`. Staged rollouts can be paused (queued upgrades are
held, not dispatched), resumed, cancelled (queued jobs cancelled), or promoted
(canary/selected/group expands to remaining compatible agents). Incompatible
agents are skipped with a reason. Rollout progress, update history and
deployment errors appear in the GUI and in `/api/avds/overview`.

## Running an agent on a host

Prerequisites: Python 3.10+ and `cryptography` (`pip install -r
avds_agent/requirements.txt`). The agent writes state under
`~/.civicshield-avds` (override with `AVDS_STATE_DIR`).

```bash
# 1. Admin creates a short-lived token in the GUI (AVDS Agents → Enroll new agent)
# 2. On the host, from the CivicShield checkout (or copy the avds_agent package):
python -m avds_agent enroll --api https://civicshield.example.com \
  --token avds_enroll_... --name plant-ubuntu-01 --group plant
python -m avds_agent run --api https://civicshield.example.com

# Or run a deterministic simulated agent (no host changes):
python -m avds_agent enroll --api https://civicshield.example.com --token ... \
  --simulate --os linux --arch x86_64 --hostname demo-01 --group demo
python -m avds_agent run --api https://civicshield.example.com \
  --simulate --os linux --arch x86_64 --hostname demo-01 --max-cycles 1
python -m avds_agent status
```

Use HTTPS in production. For a long-lived service, run the `run` command under
systemd (Linux) or a Windows Service wrapper with a dedicated restricted
service account; keep the state directory private to that account.

## Tests

`backend/tests/test_avds.py` covers enrollment, invalid/expired tokens,
revoked credentials, key rotation, replay/stale/tampered signatures,
disconnection/reconnection with retained policy, duplicate jobs and result
ACKs, typed parameter rejection, sensitive approval and unprivileged refusal,
module enable/disable + dependency rules, configuration sync, expired/invalid/
downgraded policies, apply/verify/policy rollback, signed successful upgrade,
failed activation automatic rollback, explicit version rollback, tampered
artifact/manifest rejection, incompatible OS/arch/version rollouts, all
rollout modes plus pause/resume/promote/cancel, controlled uninstall and
telemetry logs.
