# Security Policy

AVDS is a security control plane for compensating controls. We take security reports seriously and appreciate responsible disclosure.

## Reporting a vulnerability

**Please do not open a public GitHub issue for security vulnerabilities.**

Instead, use GitHub's private vulnerability reporting on this repository:

1. Go to the repository's **Security** tab.
2. Click **Report a vulnerability** (GitHub Security Advisories).
3. Include:
   - a short description of the issue and its impact,
   - affected version/commit,
   - reproduction steps or a proof of concept,
   - any suggested remediation or mitigation you can share.

If private reporting is unavailable, open a minimal issue asking for a private contact channel **without** including exploit details.

## What to expect

- We aim to acknowledge reports within a few business days.
- We will investigate, keep you updated, and coordinate disclosure timing with you.
- We may credit you in the advisory unless you prefer otherwise.

## Scope

In scope includes the code and schemas in this repository: policy validation, signed envelopes, the controller HTTP API, agent registration/heartbeat logic, the CLI, and tests.

Known and documented gaps are listed in the README ("Security posture and known gaps"). For example:

- Milestone 1 has no TLS; the controller is loopback-only by default.
- HMAC-SHA256 is symmetric and intended as the Milestone 1 trust-path mechanism; Ed25519 is planned for production use.
- State is in memory in Milestone 1.
- Agents do not apply policies yet in Milestone 1.

Reports that simply restate these documented gaps are not new vulnerabilities, but we welcome contributions toward fixing them.

## Please do not

- Test against systems you do not own or have explicit permission to test.
- Include real customer data, secrets, tokens, or private keys in reports or issues.
