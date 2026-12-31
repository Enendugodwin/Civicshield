# Architecture

AVDS separates *what to enforce* from *who applies it* and *who proves it happened*.

![AVDS architecture](assets/architecture.png)

## Components

### Controller (control plane)

- **Service layer** (`controller/service.py`) — transport-agnostic application operations
- **HTTP adapter** (`controller/server.py`) — standard-library HTTP server with bearer auth, body cap, structured errors
- **Policy store** (`controller/store.py`) — versioned store that accepts only verified envelopes; enforces lifecycle distribution rules
- **Agent registry** (`controller/registry.py`) — registration, liveness from timestamps, bundle comparison
- **Signing** (`signing.py`) — envelope verification (HMAC-SHA256 over canonical JSON; Ed25519 planned)

### Agents

- **Agent client** (`agent/client.py`) — registers, heartbeats with a monotonic `seq`, fetches policy bundle, reports coarse telemetry
- **Network agent / Endpoint agent** — two declared types; each declares capabilities and labels. Enforcement adapters arrive in Milestone 4.

### Data model

- `models.py` + `schemas/*.json` — Policy, Control, AgentInfo, Heartbeat, Envelope
- `validation.py` — dependency-free JSON Schema subset + schema lint for our own schemas

## Request and trust flow

1. Author validates a policy locally (`avds validate`).
2. Policy is wrapped in a signed envelope (`avds sign`).
3. Controller verifies signature **before** parsing, validates the policy, stores it as a version.
4. `pending_approval` policies are never returned to agents.
5. Active, unexpired policies are returned to agents matching layer/capability.
6. Agents apply bundles atomically (planned enforcers); agents report liveness and policy versions.

## Design constraints

- No third-party runtime dependencies
- Deny-by-default ingestion (needs configured verification keyring)
- Loopback-only anonymous access; bearer token required from non-loopback
- Stable error codes, no tracebacks
- Canonical JSON signing binds `alg` and `key_id`
- AI (Milestone 5) only drafts behind the deterministic compiler and can never approve, sign, or bypass validation

## Architecture decision records

- [Controller transport](adr/001.md)
- [Schema validation](adr/002.md)
- [Envelope signatures](adr/003.md)
- [Policy ingestion](adr/004.md)
- [Patch obligation](adr/005.md)
- [Policy checkpoints](adr/006.md)
