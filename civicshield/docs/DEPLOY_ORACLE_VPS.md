# Deploy CivicShield on an Oracle Cloud Free VPS (Docker)

CivicShield ships as a single Docker image: the FastAPI backend serves `/api/*`
and the built React dashboard from the same container. This guide targets an
Oracle Cloud Always Free compute instance and keeps the stack self-contained so
the same VPS can host other Docker applications alongside it.

## What you get

- `Dockerfile` — multi-stage build (Node builds `frontend/dist`, Python runtime
  runs `uvicorn`, non-root user, healthcheck, `/data` volume).
- `docker-compose.yml` — compose project `civicshield` with the app container,
  a **PostgreSQL 16** database container (`civicshield-postgres`), a private
  compose network, two named volumes (`civicshield-pgdata`, `civicshield-data`)
  and a configurable published web port.
- `.env.docker.example` — template for all runtime settings including Postgres
  credentials.

State lives in two volumes: **PostgreSQL data** (`civicshield-pgdata`) holds the
application database (assets, findings, FixPilot plans, AVDS control plane),
and `civicshield-data` (`/data`) holds the AVDS signing key and file caches, so
redeploys and restarts keep state.

## 1. Create the Free VPS

The repo includes `deploy/oracle/oci_sdk_always_free.py`, which creates the VCN,
Internet Gateway, public subnet and ingress rules (SSH 22 + web 8080), then
retries Always Free instance launches until capacity is available. See
`deploy/oracle/README.md`.

In Oracle Cloud Console → **Compute → Instances → Create instance**:

- **Image:** Ubuntu 22.04 or 24.04 (or Oracle Linux 8/9).
- **Shape:** `VM.Standard.A1.Flex` (Ampere ARM, Always Free up to 2 OCPUs /
  12 GB RAM per current Oracle limits) is recommended and works with this image.
  The AMD `VM.Standard.E2.1.Micro` (1 GB RAM) can also run the container, but the
  frontend build may need swap (see Troubleshooting). Both are home-region only;
  if Oracle reports "Out of host capacity", try again later or another fault
  domain — do not pick a non-Always-Free shape.
- **Networking:** keep the default VCN, or note which subnet/security list it
  uses.
- **SSH keys:** add your public key.

Docker Hub images used here (`node:20-bookworm-slim`, `python:3.12-slim-bookworm`)
are multi-arch, so they build natively on ARM Ampere instances.

## 2. Open the port (VCN + host firewall)

**Oracle VCN (required).** In the instance's subnet → **Security Lists** (or the
NSG attached to the instance) → **Add Ingress Rule**:

- Source CIDR: `0.0.0.0/0`
- IP Protocol: TCP
- Destination Port Range: `8080` (or `80`/`443` if you put a reverse proxy in
  front)

**Host firewall (required on Oracle images).** Oracle's Ubuntu images block ports
with `iptables` in addition to the VCN:

```bash
# Ubuntu (Oracle image uses iptables + netfilter-persistent)
sudo iptables -I INPUT 6 -m state --state NEW -p tcp --dport 8080 -j ACCEPT
sudo netfilter-persistent save

# Oracle Linux alternative
# sudo firewall-cmd --permanent --add-port=8080/tcp && sudo firewall-cmd --reload
```

Keep SSH (port 22) open. Do not open the SQLite/API internals to anything else.

## 3. Install Docker Engine + Compose plugin (Ubuntu)

```bash
sudo apt-get update
sudo apt-get install -y ca-certificates curl gnupg git
sudo install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/ubuntu/gpg | sudo gpg --dearmor -o /etc/apt/keyrings/docker.gpg
sudo chmod a+r /etc/apt/keyrings/docker.gpg
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo "$VERSION_CODENAME") stable" | sudo tee /etc/apt/sources.list.d/docker.list > /dev/null
sudo apt-get update
sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
sudo usermod -aG docker "$USER"
newgrp docker
docker --version && docker compose version
```

## 4. Deploy CivicShield

Clone the repository on the VPS, enter the `civicshield/` directory (the folder
containing `Dockerfile` and `docker-compose.yml`), then:

```bash
cp .env.docker.example .env
chmod 600 .env
# optional: edit .env — set DEEPSEEK_API_KEY (provider defaults to deepseek;
# leave the key empty for the offline deterministic fallback).

docker compose up -d --build
docker compose ps
docker compose logs -f civicshield
```

First boot starts PostgreSQL, creates the schema, and seeds the demo estate
(13 assets, estate `a`) when the database is empty. Postgres readiness is gated
by its healthcheck before the app starts; the app healthcheck turns `healthy`
within ~25 seconds.

Verify:

```bash
curl http://127.0.0.1:8080/api/health
# {"status":"ok","ai":{...}}
curl -I http://127.0.0.1:8080/
# 200 OK, serves the dashboard
```

Open `http://<your-vps-public-ip>:8080` in a browser.

### Configuration

All settings are read from `.env` next to `docker-compose.yml` (see
`.env.docker.example` for the full list). The most useful ones:

| Variable | Default | Purpose |
|---|---|---|
| `CIVICSHIELD_BIND` | `0.0.0.0` | Host address to publish on; use `127.0.0.1` behind a reverse proxy |
| `CIVICSHIELD_PORT` | `8080` | Host port; make it unique per app on a shared VPS |
| `CIVICSHIELD_SEED_ENV` | `a` | Demo estate on first boot (`a` community network, `b` SaaS, `c` hybrid) |
| `CIVICSHIELD_AUTO_SEED` | `1` | Seed only when the DB has no assets |
| `CIVICSHIELD_AI_PROVIDER` | `deepseek` | `deepseek` (live when a key is set; offline fallback otherwise), `mock`, or `disabled` |
| `DEEPSEEK_API_KEY` | empty | Required only for live DeepSeek; never commit `.env` |
| `DEEPSEEK_API_BASE_URL` / `DEEPSEEK_MODEL_ID` | `https://api.deepseek.com/v1` / `deepseek-chat` | DeepSeek API endpoint/model (or OpenCode Go gateway `https://opencode.ai/inference/go/v1` + `deepseek-v4.1-flash`) |
| `PROTECTOR_ENABLED` | `1` | In-process background scheduler |
| `POSTGRES_USER` / `POSTGRES_PASSWORD` / `POSTGRES_DB` | `civicshield` / `civicshield` / `civicshield` | Bundled PostgreSQL credentials; change them in `.env` |
| `DATABASE_URL` | `postgresql+psycopg://civicshield:civicshield@postgres:5432/civicshield` | PostgreSQL connection; must match the Postgres credentials (or point at external/managed Postgres) |

PostgreSQL 16 runs as the `postgres` compose service on the private compose
network (port 5432 is not published to the host); data lives in the
`civicshield-pgdata` volume.

Changing `.env` requires `docker compose up -d` to recreate the containers.

## 5. Hosting other applications on the same VPS

The stack is isolated: compose project `civicshield`, container `civicshield`,
volume `civicshield-data`, and one published port. To add another app:

1. Put each app in its own directory with its own `docker-compose.yml` and a
   unique project name (`name: myotherapp`).
2. Pick a unique host port for each app, e.g. CivicShield `CIVICSHIELD_PORT=8080`,
   another app `8081`. Never publish two containers on the same host port.
3. Create one shared reverse proxy on the host for ports 80/443 (for example
   Caddy with automatic HTTPS), and bind app containers to localhost:

   ```bash
   # One-time Caddy install on Ubuntu (official repository)
   sudo apt install -y debian-keyring debian-archive-keyring apt-transport-https curl
   curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' \
     | sudo gpg --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
   curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' \
     | sudo tee /etc/apt/sources.list.d/caddy-stable.list
   sudo apt update && sudo apt install -y caddy
   ```

   Then bind CivicShield (and every other app) to localhost only:

   ```bash
   # civicshield/.env
   CIVICSHIELD_BIND=127.0.0.1
   CIVICSHIELD_PORT=8080
   ```

   ```caddyfile
   # /etc/caddy/Caddyfile  (Caddy installed on the host, owns :80/:443)
   civicshield.example.com {
       reverse_proxy 127.0.0.1:8080
   }
   otherapp.example.com {
       reverse_proxy 127.0.0.1:8081
   }
   ```

   Point DNS A/AAAA records at the VPS, open TCP 80 and 443 in the VCN security
   list and host firewall, then `sudo systemctl reload caddy`. Caddy obtains and
   renews TLS certificates automatically; each app keeps its own port and
   compose project with no shared state.
4. Open only the ports you actually need in the VCN security list. Apps bound to
   `127.0.0.1` are reachable only through the proxy.

> **Exposure warning:** CivicShield's role handling is a demo `X-Role` header,
> not real authentication. Anyone who can reach the app can act as admin. Keep
> it behind the reverse proxy with an allowlist/VPN or proxy-level basic auth
> (e.g. Caddy `basic_auth`), or restrict the source IP in the VCN security list,
> before exposing it to the public internet.

## 6. Operations

```bash
# Status / logs
docker compose ps
docker compose logs -f --tail=100 civicshield

# Update to the latest code (keeps the volume)
git pull
docker compose up -d --build
docker image prune -f

# Stop / start (volume data is preserved)
docker compose stop
docker compose start
```

### Backup and restore

The `civicshield-data` volume contains the AVDS control-plane signing key at
`/data/avds_signing_key.pem` (or mount your own key via `AVDS_SIGNING_KEY_PATH`)
and file caches. Losing or rotating that key means agents must re-pin the new
public key; back it up with the volume. The application database lives in the
`civicshield-pgdata` volume — back up Postgres with `pg_dump`:

```bash
# Database dump (writes civicshield-db-YYYY-MM-DD.sql in the current directory)
docker compose exec -T postgres pg_dump -U civicshield civicshield > civicshield-db-$(date +%F).sql

# Restore (stop the app first; replace filename with your backup)
docker compose stop civicshield
cat civicshield-db-YYYY-MM-DD.sql | docker compose exec -T postgres psql -U civicshield -d civicshield
docker compose start civicshield

# Backup runtime files (AVDS signing key/caches)
docker run --rm -v civicshield-data:/data -v "$PWD":/backup alpine \
  tar czf /backup/civicshield-data-$(date +%F).tgz -C /data .
```

You can put the backup command in a cron job and copy the tarballs off the VPS.

### Troubleshooting

- **`CIVICSHIELD_PORT` already allocated / address in use** — another container
  or process owns that host port. Pick a different `CIVICSHIELD_PORT` in `.env`
  and run `docker compose up -d`. `sudo ss -ltnp | grep :8080` shows the owner.
- **Build fails or is killed on the 1 GB AMD Micro shape** — add swap before
  building (2 GB is enough):
  ```bash
  sudo fallocate -l 2G /swapfile && sudo chmod 600 /swapfile
  sudo mkswap /swapfile && sudo swapon /swapfile
  echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab
  ```
- **Page not reachable but `curl 127.0.0.1:8080` works** — the Oracle VCN
  ingress rule or the host `iptables`/firewalld rule for the port is missing
  (section 2).
- **Permission denied writing `/data`** — you replaced the named volume with a
  bind mount owned by another UID. Either use the named volume (default) or
  `chown -R 10001:10001 <host-dir>` (the container runs as UID/GID 10001).
- **AI answers show the offline badge** — expected when no key is set; set
  `DEEPSEEK_API_KEY` (and base URL/model if using the OpenCode Go gateway) in
  `.env`, then `docker compose up -d` and check `/api/remediation/ai/status`
  (`mode: live`) or `/api/health`.
- **App exits with a Postgres connection error** — check `docker compose ps`
  shows `civicshield-postgres` healthy and that `DATABASE_URL` credentials match
  `POSTGRES_USER` / `POSTGRES_PASSWORD` / `POSTGRES_DB` in `.env`. Changing only
  one of them causes authentication failures.
- **Only one uvicorn worker is used** — the in-process protector scheduler and
  SQLite-style single-node assumptions are not multi-worker safe yet; scale
  vertically or add an external job queue/lock before running multiple replicas.
  PostgreSQL is the database backend; SQLite remains only as an explicit test
  override.
