# AVDS Roadmap

AVDS is built in deliberate layers: each layer becomes able to *act* only after the layer that *validates* it exists.

## Milestone 1 — Control-plane foundation (done)

Policy/control schemas, safety invariants, signed envelopes, versioned store, agent registry and heartbeats, HTTP API, CLI, tests.

## Milestone 2 — Transport trust and persistence (next)

- TLS/mTLS agent identity and transport security
- Ed25519 public-key envelopes (coexisting with HMAC via `alg`)
- SQLite persistence for policy store, registry, and audit state
- Agent-side policy cache for restart resilience
- Decide agent enrolment model (shared per-site CA vs per-agent certificates with revocation)

## Milestone 3 — Vulnerability ingestion and control mapping

- Ingest public vulnerability data from MSRC, NVD, and CISA KEV
- Map CVEs / vulnerability classes to candidate control classes
- Build a review queue for policy authors

## Milestone 4 — Deterministic compiler and enforcers

- Per-kind `spec` schemas for each control class
- Deterministic compiler from policy spec → concrete firewall/WAF/host rule
- Network enforcer (starting with Windows firewall controls)
- Endpoint enforcer (starting with Windows service/registry controls)
- Monitor mode, pre-deployment validation, and automatic rollback

## Milestone 5 — AI-assisted drafting (behind the compiler)

- LLM drafting assistant for policy and control proposals from advisories
- Advisory → candidate policy drafted as untrusted input
- Same schema, invariants, validation, approval, and signing as hand-written policies
- Adversarial tests proving the model cannot bypass the compiler or approval gates

## Milestone 6 — Operations at scale

- Approval UI and dashboards
- Audit log UI and exports
- Multi-site scale-out
- SIEM/ticketing integrations

## Extension model

The eight built-in control kinds are a starting vocabulary, not a limit. New control classes are added by defining a schema for their `spec`, adding the kind, implementing a deterministic compiler step, and providing a network or endpoint enforcer adapter. The same policy storage, signing, approval, distribution, liveness, versioning, and rollback apply unchanged. Planned extension examples include DLP, FIM, vulnerability-management actions, application allowlisting, and cloud/identity controls.

## Out of scope

AVDS does not scan, exploit, or attack targets, and it does not replace patching. Compensating controls reduce exposure; only the vendor security update (or removing the vulnerable component) removes the root cause.
