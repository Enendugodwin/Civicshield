# AVDS data model (v1.0)

Four documents cross a component boundary in AVDS. All are defined as JSON
Schema in `avds/schemas/` and validated by `avds/validation.py` before any code
reads a field. Every object rejects unknown properties, so a typo fails loudly
instead of silently disabling a security-relevant check.

* [Policy](#policy) - what to block, why, and how confident we are
* [Control](#control) - one enforcement action inside a policy
* [Agent registration](#agent-registration) - who is on the network
* [Heartbeat](#heartbeat) - liveness and minimal telemetry
* [Signed envelope](#signed-envelope) - how policies travel

---

## Policy

`avds/schemas/policy.json`. One document per vulnerability (or tightly related
CVE cluster), holding every control needed to close the exploit path.

| Field | Type | Req | Notes |
|---|---|---|---|
| `schema_version` | `"1.0"` | yes | Const. Bumped on any breaking change. |
| `policy_id` | string | yes | `^[a-z0-9][a-z0-9._-]{2,63}$`. Build with `make_policy_id()`. |
| `title` | string | yes | 5-200 chars, human-scannable. |
| `description` | string | no | Max 4000 chars. |
| `cve_ids` | string[] | yes | `^CVE-\d{4}-\d{4,7}$`, unique, 1-20. |
| `affected` | object | yes | `vendor`, `product` required; optional `component`, `versions[]`. |
| `attack_vector` | enum | yes | `network` / `adjacent` / `local` / `physical` (CVSS vocabulary, so it maps 1:1 from NVD). |
| `attack_path` | object | no | `description`, `technique_ids[]` (ATT&CK `T####[.###]`), `prerequisites[]`. |
| `controls` | object[] | yes | 1-20. See below. |
| `remediation` | object | yes | `patch_required` (const `true`), `root_cause_note` (>=20 chars), optional `patch_refs`, `vendor_guidance`, `decommission_option`. |
| `confidence` | object | yes | `score` 0-1, `basis` (>=5 chars), optional `source`: `curated` / `derived` / `llm_assisted`. |
| `validation` | object | yes | `method`, `status`, optional `test_refs`, `notes`. |
| `lifecycle` | object | yes | `state`, `created_at`, `created_by`; optional `updated_at`, `approved_by`, `expires_at`, `rollback_policy_id`. |

### Cross-field invariants

JSON Schema cannot express these, so `avds/models.py` enforces them and they are
covered by tests:

1. **Patching is always acknowledged.** `remediation.patch_required` is
   `const: true`. A document that claims a compensating control is a fix is
   invalid, by construction.
2. **High-risk controls need explicit approval.** `service_disable`,
   `policy_registry` and `tls_restrict` must set `requires_approval: true`.
   Anything that stops a service or edits system policy is a change-management
   event, not a background action.
3. **Monitor mode needs a reason.** `fail_mode: "monitor"` requires a
   `rationale`, so a staged rollout is documented rather than forgotten.
4. **Approved means someone approved.** States `approved` and `active` require
   `lifecycle.approved_by`.
5. **Active means tested.** `state: "active"` requires
   `validation.status: "passed"`. A control is not deployed on the strength of
   a plausible-looking rule.
6. **Expiry is meaningful.** `expires_at`, when present, must be after
   `created_at`; expired policies are never distributed.

### Lifecycle

```
draft ──► pending_approval ──► approved ──► active ──┬─► rolled_back
                                                     └─► expired
```

Only `active` (and unexpired) policies reach agents. Rollback points at a
concrete earlier document via `lifecycle.rollback_policy_id`; the store keeps
every version, so a rollback never reconstructs a rule from memory.

---

## Control

| Field | Type | Req | Notes |
|---|---|---|---|
| `control_id` | string | yes | Stable within the policy. |
| `layer` | enum | yes | `network` / `endpoint` / `hybrid`. `hybrid` reaches both agent types. |
| `kind` | enum | yes | `firewall_block`, `waf_rule`, `access_restrict`, `tls_restrict`, `service_disable`, `policy_registry`, `mount_restrict`, `audit_only`. |
| `spec` | object | yes | Kind-specific parameters, free-form in v1.0. |
| `rationale` | string | no | Why this control, in one sentence. Required for monitor mode. |
| `requires_approval` | bool | no | Mandatory `true` for high-risk kinds. |
| `fail_mode` | enum | no | `enforce` (default) or `monitor`. |
| `residual_risk` | string | no | What breaks or remains exposed. |

`spec` is intentionally unconstrained in Milestone 1: its shape depends on the
kind (`firewall_block` needs ports and source groups; `waf_rule` needs a
signature and an engine). The deterministic compiler (Milestone 3) adds a
per-kind schema and generates the concrete rule, so `spec` never becomes
"whatever the last tool emitted".

---

## Agent registration

`avds/schemas/agent_info.json`. Sent on start and after any controller restart.

| Field | Type | Req | Notes |
|---|---|---|---|
| `agent_id` | string | yes | `^[A-Za-z0-9][A-Za-z0-9._-]{2,127}$`, stable across restarts. |
| `agent_type` | enum | yes | `network` / `endpoint`. Immutable per id; changing it is a 409 conflict. |
| `hostname`, `os`, `agent_version` | string | yes | Inventory and debugging. |
| `capabilities` | enum[] | no | Declared enforcement primitives. The controller must not assign a control an agent cannot apply. |
| `labels` | object | no | Free-form `string → string` (site, environment), 64 chars each. |

---

## Heartbeat

`avds/schemas/heartbeat.json`. Liveness plus a **deliberately minimal**
telemetry summary.

| Field | Type | Req | Notes |
|---|---|---|---|
| `seq` | integer | yes | Strictly increasing. Duplicates are flagged, gaps reported. |
| `sent_at` | date-time | yes | Agent clock; the controller records its own `accepted_at`. |
| `policy_version` | string \| null | no | Opaque bundle label the agent believes it enforces. |
| `health` | object | yes | `status`: `ok`/`degraded`/`error`; optional `uptime_s`, `last_policy_apply`, `notes`. |
| `telemetry` | object | no | Only `event_counts` (coarse counters) and `policy_ids_active`. |

Not collected, by design: packet contents, payloads, URLs, file paths,
usernames, process command lines. The controller needs to know *whether* an
agent is alive and *which* policies it holds, not what its users are doing. Any
attempt to widen `telemetry` fails validation (there is a test for it).

---

## Signed envelope

`avds/schemas/envelope.json`. The only shape in which a policy may cross the
trust boundary.

```json
{
  "schema_version": "1.0",
  "alg": "hmac-sha256",
  "key_id": "lab-2026-01",
  "payload": { "...the policy..." },
  "signature": "64 lowercase hex characters"
}
```

The signature covers `canonical_bytes({"alg": ..., "key_id": ..., "payload": ...})`:

* **canonical** means sorted keys and no whitespace, so a re-serialized payload
  still verifies;
* **`alg` and `key_id` are inside the signed material**, so an attacker cannot
  relabel a signature to a different key or algorithm (algorithm confusion).

Verification happens before parsing: the store calls `verify_envelope()` and
only then constructs a `Policy`. A valid signature over an invalid policy is
still rejected (tested), so a compromised or buggy key holder cannot push a
malformed document into the enforcement path.

---

## Ordering guarantees

Agents apply a policy bundle atomically: fetch, verify each envelope, reject the
whole batch on any failure, then apply. Partial application is the failure mode
that leaves a host half-protected while looking healthy, so it is forbidden at
this layer too.
