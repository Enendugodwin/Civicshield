# AVDS — Adaptive Vulnerability Defense System

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Tests](https://github.com/Enendugodwin/Civicshield/actions/workflows/avds-tests.yml/badge.svg)](https://github.com/Enendugodwin/Civicshield/actions/workflows/avds-tests.yml)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-3776AB.svg)](https://www.python.org/)

**A policy-driven control plane for compensating security controls: apply, approve, sign, distribute, verify, and roll back mitigations while the real patch is still on its way.**

> **AVDS does not fix vulnerabilities.** A firewall rule, a WAF signature, or a disabled service changes *who can reach the flaw*, not the flaw itself. Only the vendor security update — or removing the vulnerable component — removes the root cause. The policy schema pins `remediation.patch_required` to `true`, so a policy that pretends otherwise is rejected at validation time.
>
> AVDS never scans, exploits, or attacks a target. It decides *what* control to apply; agents receive declarative policy and report liveness.

---

## Who this is for / when not to use it

Security teams waiting for a patch window can use AVDS in a lab to model
temporary controls, review approvals and check which agents receive a policy.
Researchers and contributors can experiment with the controller and agent
protocol using the examples and tests.

AVDS is neither a vulnerability scanner nor a patch manager. Milestone 1
covers policy distribution and agent communication. Agents do not yet
enforce controls in production. Keep existing protections and patch plans in place.

## Why AVDS?

When a critical Windows vulnerability lands, the patch window can be weeks away. Teams improvise with firewall rules, disabled services, and WAF signatures tracked in tickets and spreadsheets — controls that are hard to approve, test, audit, and roll back.

AVDS gives those compensations the same rigor as code:

- **Versioned policies** with schema validation and safety invariants
- **Signed envelopes** verified before parsing
- **Approval and validation gates** enforced by the store, not the UI
- **Modular agents** that declare capabilities and report liveness
- **Atomic distribution** of active, unexpired policy bundles
- **Exact-version rollback** and a clear audit trail

![AVDS architecture](docs/assets/architecture.png)

*Milestone 1 implements the policy control plane and signed distribution loop. Enforcement adapters, TLS/mTLS, persistence, and AI-assisted drafting are the next milestones.*

---

## Quickstart

AVDS has **zero runtime dependencies** and requires Python 3.9+.

```bash
git clone https://github.com/Enendugodwin/Civicshield.git
cd Civicshield/avds
python -m venv .venv
source .venv/bin/activate          # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -e .
python -m unittest discover -s tests -t .
```

### Run the loopback demo

```bash
python examples/quickstart.py
```

The script starts a local controller, waits for `/healthz`, runs one agent heartbeat, fetches the policy bundle, and shuts down cleanly.

Or drive it manually:

```bash
python -m avds version
python -m avds validate examples/policy.wsus.example.json
python -m avds controller --port 8081
```

In another terminal:

```bash
python -m avds agent --controller-url http://127.0.0.1:8081 \
  --agent-id lab-net-01 --type network --once
```

A `pending_approval` policy is stored but never distributed. To ingest a signed policy, configure a verification keyring and use `python -m avds sign` — see [docs/data-model.md](docs/data-model.md) and `python -m avds --help`.

---

## Status: Milestone 1 complete

**Built and tested (145 tests, no external services):**

- Policy / Control / AgentInfo / Heartbeat schemas in JSON Schema + validated Python types
- Cross-field invariants: approval rules, "active means tested", expiry, `patch_required: true`
- Signed policy envelopes (HMAC-SHA256 over canonical JSON, `alg` and `key_id` bound)
- Agent registration, heartbeat, and liveness (`online` / `stale` / `offline`)
- Versioned policy store accepting only verified envelopes
- Stdlib HTTP controller API (auth, 64 KiB body caps, stable error codes)
- CLI: `controller`, `agent`, `validate`, `sign`, `verify`, `schema`

**Deliberately next (see [docs/roadmap.md](docs/roadmap.md)):**

- Milestone 2 — TLS/mTLS agent identity, Ed25519 envelopes, SQLite persistence, agent-side cache
- Milestone 3 — MSRC/NVD/CISA KEV ingestion and CVE → control-class mapping
- Milestone 4 — deterministic rule compiler and network/endpoint enforcers with rollback
- Milestone 5 — LLM-assisted drafting behind the compiler (never in the enforcement path)
- Milestone 6 — approval UI, audit log, dashboards, multi-site scale-out

AVDS never claims more than it implements. If enforcement is not implemented yet on your branch, the report says so.

---

## Architecture

```
avds/
  models.py            Policy, Control, AgentInfo, Heartbeat (+ invariants)
  schemas/             JSON Schema for every boundary document
  validation.py        Dependency-free JSON Schema subset + schema lint
  signing.py           Signed envelopes (canonical JSON, HMAC-SHA256)
  errors.py            Stable error codes and HTTP statuses
  cli.py               controller, agent, validate, sign, verify, schema
  controller/
    registry.py        Agent registry and timestamp-based liveness
    store.py           Versioned policy store (verified envelopes only)
    service.py         Transport-agnostic application layer
    server.py          Stdlib HTTP adapter
  agent/
    client.py          Registration, heartbeat, policy fetch, bounded loop
docs/                  Data model, milestone notes, roadmap, assets
examples/              Illustrative policy, heartbeat, and quickstart script
tests/                 145 unit and integration tests
```

### Core invariants

1. **Patching is always acknowledged.** `remediation.patch_required` is a constant `true`.
2. **High-risk controls need explicit approval.** `service_disable`, `policy_registry`, and `tls_restrict` require `requires_approval: true`.
3. **Monitor mode needs a reason.** `fail_mode: "monitor"` requires a rationale.
4. **Approved means someone approved.** `approved`/`active` states require `lifecycle.approved_by`.
5. **Active means tested.** `state: "active"` requires `validation.status: "passed"`.
6. **Expiry is meaningful.** Expired policies are never distributed.

### Lifecycle

`draft → pending_approval → approved → active → rolled_back / expired`

Only active, unexpired policies reach agents. Rollback points to a concrete earlier document; the store keeps every version.

![Policy lifecycle and AI guardrails](docs/assets/lifecycle-ai.png)

---

## Security posture (and known gaps)

**Enforced today:** deny-by-default ingestion, signature verification before parsing, loopback-only anonymous access (non-loopback requests require a bearer token), constant-time token comparison, body caps, structured errors with no tracebacks, and no secrets in the repository or in command-line arguments.

**Known gaps, deliberately scheduled:**

- **No TLS yet** — loopback-only by default; do not bind to a routable address until Milestone 2.
- **HMAC-SHA256 is symmetric** — a host that can verify a policy can also mint one. Ed25519 is the production profile; `alg` is inside the envelope so both can coexist.
- **In-memory state** — controller restart loses registry/store; agents re-register automatically. Persistence lands in Milestone 2.
- **No enforcer yet** — agents receive policies but do not apply them. That is Milestone 4 and is deliberately ordered after validation, signing, and versioned distribution.
- **No LLM in the policy path** - AI drafting arrives in Milestone 5 behind the deterministic compiler and cannot bypass validation, approval, or signing.

Please report security issues privately — see [SECURITY.md](SECURITY.md).

GitHub Actions runs the same suite on Ubuntu and Windows for Python 3.9 and 3.12 via `.github/workflows/avds-tests.yml` at the repository root.

---

## Contributing

AVDS is open source under Apache-2.0 and we welcome issues, docs fixes, tests, and small focused PRs.

- Read [CONTRIBUTING.md](CONTRIBUTING.md) for local setup and PR expectations.
- Have an idea or improvement? Use the [Suggest an improvement](https://github.com/Enendugodwin/Civicshield/issues/new?template=improvement.yml) issue form or start a thread in **GitHub Discussions** — no code required.
- Look for issues labelled **`good first issue`**.
- Start or join a design discussion in **GitHub Discussions**.
- The test suite is fast and needs no network beyond loopback:

```bash
python -m unittest discover -s tests -t .
```

Areas where help is especially useful right now:

- First network enforcer adapter (Windows Firewall) with dry-run/monitor mode
- Docker Compose demo (controller + agent)
- More example policies for real CVEs
- Parser and test coverage for malformed envelopes / policy edge cases
- Documentation, diagrams, and quickstarts

---

## Design partners

We are looking for a small number of security teams — especially Windows-heavy, regulated environments — to test AVDS in monitor mode and give feedback on the policy workflow. Open an issue in this repository titled **“AVDS design partner”** or start a GitHub Discussion.

---

## License

Apache License 2.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE).

## Review upcoming policy expirations

Run `python -m avds policy expiring bundle.json --days 7 --at 2027-01-01T00:00:00Z --json`.
Omit `--json` for a table. The default window runs from now (exclusive) through
seven days ahead (inclusive). Only approved and active policies with an expiry
appear, earliest first. Supply a JSON array of full policies or a bundle with
a `policies` array of full policies or wrapped `policy` entries. The controller's
summary rows omit lifecycle details. This local report does not verify signatures
or change policy state.

## Machine-readable CLI output

Place `--json` before the command. For example, `python -m avds --json version`
prints `version` and `schema_version`. Use `python -m avds --json schema list`
for a `schemas` array. Individual schemas already print JSON.

`python -m avds --json validate examples/policy.wsus.example.json` prints one
object with `path`, `kind`, `valid` and `errors`. A malformed JSON document has a
null kind. Valid documents exit 0 and invalid documents exit 1. Usage and file
errors still go to stderr and exit 2. Omit the flag for human-readable output.
