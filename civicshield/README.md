# CivicShield — Defensive Security Platform

CivicShield is a defensive cybersecurity and cyber-resilience workspace for a
community network. It maps infrastructure, collects read-only evidence, runs deterministic
security checks, matches known-vulnerable software versions, prioritizes risk by
service impact, guides remediation and tests recovery.

## Layout

- `backend/` — FastAPI app, detection engine, collector agent and tests
- `frontend/` — React + TypeScript dashboard (Vite)
- `docs/` — architecture, detection, recovery and demo notes
- `scripts/` — helper scripts
- `sample-data/` — sample inventory fixtures

## Module gallery

Screenshots of every module from the live platform
([https://84.12.76.63.sslip.io](https://84.12.76.63.sslip.io)); full
descriptions are in [`docs/MODULES.md`](docs/MODULES.md).

| Module | Screenshot |
| --- | --- |
| Overview | ![Overview](docs/screenshots/modules/01-overview.png) |
| Infrastructure Map | ![Infrastructure Map](docs/screenshots/modules/02-infrastructure-map.png) |
| Assets | ![Assets](docs/screenshots/modules/03-assets.png) |
| Assessments | ![Assessments](docs/screenshots/modules/04-assessments.png) |
| Findings & Risk | ![Findings & Risk](docs/screenshots/modules/05-findings.png) |
| Attack Paths | ![Attack Paths](docs/screenshots/modules/06-attack-paths.png) |
| Incident Response | ![Incident Response](docs/screenshots/modules/07-incident-response.png) |
| Threat Intelligence | ![Threat Intelligence](docs/screenshots/modules/08-threat-intelligence.png) |
| Remediation | ![Remediation](docs/screenshots/modules/09-remediation.png) |
| Recovery | ![Recovery](docs/screenshots/modules/10-recovery.png) |
| AI Assistant | ![AI Assistant](docs/screenshots/modules/11-ai-assistant.png) |
| AiDR — Overview | ![AiDR Overview](docs/screenshots/modules/12-aidr-overview.png) |
| AiDR — Readiness | ![AiDR Readiness](docs/screenshots/modules/22-aidr-readiness.png) |
| AiDR — High-alert mode | ![AiDR High-alert](docs/screenshots/modules/23-aidr-high-alert.png) |
| AiDR — Events | ![AiDR Events](docs/screenshots/modules/13-aidr-events.png) |
| AiDR — Incidents | ![AiDR Incidents](docs/screenshots/modules/14-aidr-incidents.png) |
| AiDR — Detections | ![AiDR Detections](docs/screenshots/modules/15-aidr-detections.png) |
| AiDR — Response | ![AiDR Response](docs/screenshots/modules/16-aidr-response.png) |
| AiDR — Firewall | ![AiDR Firewall](docs/screenshots/modules/17-aidr-firewall.png) |
| Agent Team | ![Agent Team](docs/screenshots/modules/18-agent-team.png) |
| AVDS Agents | ![AVDS Agents](docs/screenshots/modules/19-avds-agents.png) |
| Reports | ![Reports](docs/screenshots/modules/20-reports.png) |
| Settings | ![Settings](docs/screenshots/modules/21-settings.png) |

## ARTEX detection pack

AiDR includes behavioral correlation rules and YARA rules for the ARTEX
agentic offensive framework (password spraying, machine-speed web probing,
web-shell behavior, webhook/OAST egress, secret-file access bursts, default
agent user agents/probe markers). See
[`docs/ARTEX_DETECTION.md`](docs/ARTEX_DETECTION.md).

## Quickstart

Recommended (app + PostgreSQL):

```bash
cp .env.docker.example .env
docker compose up -d --build
# http://localhost:8080
```

Manual local development needs PostgreSQL and `DATABASE_URL`, e.g.
`postgresql+psycopg://civicshield:civicshield@localhost:5432/civicshield`:

```bash
cd backend
pip install -r requirements.txt
export DATABASE_URL=postgresql+psycopg://civicshield:civicshield@localhost:5432/civicshield
uvicorn app.main:app --reload
# Seed demo data (13 assets, including router/switch network devices):
python -m app.seed        # env a: community network (default)
python -m app.seed b      # env b: Cloud SaaS (8 assets)
python -m app.seed c      # env c: hybrid enterprise (7 assets)

cd ../frontend
npm install
npm run dev
```

Health: `GET /api/health`.

## Run with Docker (app + PostgreSQL)

```bash
cp .env.docker.example .env   # change POSTGRES_PASSWORD + matching DATABASE_URL
docker compose up -d --build
# UI + API: http://localhost:8080  (health: /api/health)
```

The compose stack runs CivicShield together with **PostgreSQL 16** (private
compose network, `civicshield-pgdata` volume). The image builds the React
dashboard and serves it from the FastAPI app; `/data` stores the AVDS signing
key and caches, and the host port is configurable so it can share a VPS with
other Docker apps. For Oracle Cloud Free VPS hosting, firewall rules, backups
and co-hosting a reverse proxy, see
[`docs/DEPLOY_ORACLE_VPS.md`](docs/DEPLOY_ORACLE_VPS.md).
For the Vercel deployment, see [`DEPLOY_VERCEL.md`](DEPLOY_VERCEL.md).

Local development without Docker needs a PostgreSQL server and a `DATABASE_URL`
such as `postgresql+psycopg://civicshield:civicshield@localhost:5432/civicshield`.

## Centrally managed endpoint agents (AVDS)

`avds_agent/` is a modular, independently versioned endpoint agent managed from
the **AVDS Agents** section of the dashboard. Agents connect outbound only over
authenticated HTTPS (per-agent Ed25519 keys, short-lived enrollment tokens,
replay-protected requests), accept only typed allowlisted jobs (no remote
shell), verify signed policy bundles, and self-update only from signed releases
with staged activation and automatic rollback. AVDS is an add-on to CivicShield:
agents also assist the platform's wider workflow (read-only evidence collection
for assets, assessments, findings and recovery readiness). Simulated agents let
you demo and test the whole workflow without connecting real hosts.

See [`docs/AVDS_AGENT.md`](docs/AVDS_AGENT.md) for architecture, security
boundaries, module registry, API reference and agent CLI usage.

## Detection in one minute

```bash
# 1. Collect read-only evidence from an authorized host
python backend/agent/civicshield_agent.py collect \
  --asset-id 4 --push --run-detection \
  --api http://127.0.0.1:8000 --token operator

# 2. Or run detection against stored evidence
curl -X POST http://127.0.0.1:8000/api/detect \
  -H 'Content-Type: application/json' -d '{}'
```

The assessment engine runs 20 deterministic controls plus a bundled snapshot of
12 high-impact CVEs, and can optionally enrich declared language packages with
live OSV.dev data. Missing evidence is reported as `UNKNOWN`, never invented.

See `docs/DETECTION.md` for the evidence schema, API endpoints, operator
declarations and limitations.

## AI review through MCP

`backend/mcp_server.py` is a stdlib MCP server that lets AI agents connect to
CivicShield over stdio. It exposes asset/finding/risk/recovery tools, an
evidence-grounded `review_security_posture` tool, resources and review prompts.
Use `backend/mcp.example.json` as a client config template and see
`docs/MCP.md`.

The demo UI signs in as **Demo Owner** with the **admin** role by default. Use
the role selector in the sidebar to preview operator/viewer restrictions. This
is a demo role header, not production authentication.

## Demo estate

The seed includes a small utility with:

- Edge router `rtr-edge01`, gateway firewall `gw01`, core switch `sw-core01`
  and plant distribution switch `sw-plant01`
- Identity, application, database, backup and logging servers
- Office, plant and external assets
- Essential services, dependency relationships, backups and recovery scenarios

The Infrastructure Map displays the network devices and the service dependency
graph. Existing databases can be upgraded with
`ensure_network_assets()` and `ensure_demo_evidence()` from `app.seed`.

## Safety

All assets and evidence are synthetic demo data unless an operator explicitly
collects from an authorized host. The collector is read-only and does not scan
networks. Destructive recovery or remediation actions remain simulated and
require human approval.
