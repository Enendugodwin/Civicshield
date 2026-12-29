# Changelog

All notable changes to AVDS are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project adheres to [Semantic Versioning](https://semver.org/).

## [0.1.0] — 2026-12-13

Milestone 1: control-plane foundation and signed policy distribution loop.

### Added

- Policy, Control, AgentInfo, and Heartbeat documents as JSON Schema plus validated Python types
- Cross-field invariants: `patch_required` constant `true`, high-risk control approval flags, monitor-mode rationale, approved-by requirement, active-means-tested, and expiry ordering
- Signed policy envelopes (HMAC-SHA256 over canonical JSON, `alg` and `key_id` bound inside the signed material)
- Versioned policy store accepting only verified envelopes and rejecting invalid policies even under a valid signature
- Agent registry with timestamp-based liveness (`online` / `stale` / `offline`)
- Stdlib HTTP controller API with bearer-token support, loopback-only default, body caps, and stable structured errors
- Agent client with registration, heartbeat, policy fetch, and bounded failure-tolerant loop
- CLI: `controller`, `agent`, `validate`, `sign`, `verify`, `schema`, `version`
- Examples, data-model reference, and milestone notes
- 145 unit/integration tests with no external services

### Known gaps (scheduled)

- TLS/mTLS and Ed25519 envelopes (Milestone 2)
- SQLite persistence and agent-side cache (Milestone 2)
- MSRC/NVD/CISA KEV ingestion and control-class mapping (Milestone 3)
- Deterministic rule compiler and network/endpoint enforcers (Milestone 4)
- LLM-assisted drafting behind the compiler (Milestone 5)
- Approval UI, audit log, and dashboards (Milestone 6)
