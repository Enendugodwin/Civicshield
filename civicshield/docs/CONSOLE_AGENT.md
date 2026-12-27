# Bring your own agent (console access)

Settings → **Agent access** lets an administrator connect an external AI agent
(Claude Code, Codex, Cursor, Kiro, Muse, or any LLM agent with a shell tool)
to operate the CivicShield console through the API.

## Flow

1. Admin picks an optional label and a role (`operator` recommended,
   `admin` full control, `viewer` read-only) and clicks **Generate connect
   command**.
2. Copy the authentication command into the agent. It runs:

   ```bash
   curl -fsSL -H "Authorization: Bearer csag_..." -H "X-Tenant: live" \
     "https://<host>/api/console-agent/bootstrap"
   ```

3. The bootstrap response is a Markdown operating manual containing the
   request contract, a console API map, start-here calls, and safety rules.
   The agent then authenticates every request with the same Bearer token and
   can read posture, triage incidents, use the AI Assistant, and create /
   approve / revert AiDR response actions according to its role.
4. **Disconnect** revokes the token immediately. Generating a new command
   rotates the token (the previous one stops working). Tokens expire after
   `CIVICSHIELD_AGENT_TTL_HOURS` (default 168 = 7 days); override with that env
   var or `CIVICSHIELD_PUBLIC_URL` to pin the URL printed in the manual.

## Security

- Tokens are `csag_` bearer tokens; only a SHA-256 hash is stored in the
  tenant-scoped `console_agent.connection` AppSetting. The plaintext command is
  shown once and never returned by `GET /api/console-agent/status`.
- A valid agent token resolves to `agent:<label>` with the connection's role.
  `X-Role` / other demo headers cannot escalate it.
- Every connect, rotate and disconnect is audit-logged. API requests are
  attributed to `agent:<label>` in existing audit records.
- The agent can call `POST /api/console-agent/heartbeat` to update liveness and
  its current activity; Settings polls status and shows connected state,
  last seen, last request, request count, heartbeats and activity.

## Endpoints

| Endpoint | Auth | Purpose |
|---|---|---|
| `GET /api/console-agent/status` | admin | Connection status (never returns token) |
| `POST /api/console-agent/connect` | admin | Issue/rotate command (`label`, `role`, optional `public_url`) |
| `POST /api/console-agent/disconnect` | admin | Revoke token and disconnect |
| `GET /api/console-agent/bootstrap` | agent token | Markdown operating manual |
| `POST /api/console-agent/heartbeat` | agent token | Update last seen / activity |

## Tests

```bash
cd backend
.venv/Scripts/python.exe -m pytest tests/test_console_agent.py -q
```
