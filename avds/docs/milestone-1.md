# Milestone 1 - repository, data model, agent communication

Scope from the project plan: *"Initialize project repo. Define data models
(JSON schema for policies). Set up agent communication (e.g. simple gRPC or HTTP
API skeleton). Write a test that two agents can exchange a heartbeat message."*

Everything below was run, not estimated. No fabricated results.

## 1. What was built

| Layer | Module | What it does |
|---|---|---|
| Data model | `avds/schemas/*.json`, `avds/models.py` | Policy / Control / AgentInfo / Heartbeat as JSON Schema plus validated Python types with cross-field invariants |
| Validation | `avds/validation.py` | A JSON Schema subset implemented in-house, plus a lint pass that catches misspelled keywords in our own schemas |
| Trust | `avds/signing.py` | Signed envelopes; HMAC-SHA256 over canonical bytes binding `alg` + `key_id` |
| Communication | `avds/controller/server.py`, `avds/agent/client.py` | Register, heartbeat, fetch policies |
| State | `avds/controller/registry.py`, `store.py` | Liveness from timestamps; versioned store that only accepts verified envelopes |
| Entry points | `avds/cli.py` | `controller`, `agent`, `validate`, `sign`, `verify`, `schema` |

## 2. Acceptance evidence

**Automated:** `python -m unittest discover -s tests -t .` → **145 tests, OK**,
~7 s on a Windows 10 host, Python 3.12.10.

**Live end-to-end run** (controller process + real CLI, loopback):

```
GET  /healthz                      -> {"status":"ok"}
agent --once                       -> registered: true, ack status: online,
                                      current_policy_version: "empty"
sign + POST /v1/policies           -> version 1, state pending_approval
POST tampered envelope             -> 400 signature_error
GET  /v1/policies?agent_type=network
       with pending_approval policy -> []          (approval gate holds)
       after re-ingesting as active -> 1 policy, policy_version "bundle-44100fa08570"
```

The last two lines are the important ones: the approval gate and the
distribution filter are enforced by the store, not by the caller.

## 3. Design decisions and why

**Raw HTTP instead of gRPC.** The plan allowed either. HTTP over the stdlib
gives zero runtime dependencies (the whole package installs with `pip install .`
and needs nothing from PyPI), keeps the wire format inspectable with `curl`, and
keeps the application layer (`ControllerServer.service`) transport-agnostic. If
gRPC is wanted later for streaming or cross-language agents, `service.py` is
already the seam.

**Stdlib JSON Schema subset instead of the `jsonschema` package.** Two
constraints drove this: restricted/offline lab hosts where adding a dependency
is a change-control item, and the requirement that a schema typo must fail
loudly. `assert_supported_keywords()` is run against every shipped schema in the
test suite, so an unknown keyword breaks the build rather than silently
disabling a check.

**HMAC-SHA256 now, Ed25519 next.** HMAC proves the trust path with no crypto
dependency. Its weakness is real and documented: symmetric verification means
every host that can check a policy could also mint one. Ed25519 is the
production profile; `alg` lives in the envelope so both can coexist during
rollout. Nothing in the envelope format has to change.

**`patch_required: true` as a schema constant.** The project's core honesty
requirement ("only patching eliminates the root cause") is enforced in the data
model instead of in prose. A policy that contradicts it cannot be ingested.

**Deny-by-default ingestion.** The controller starts with policy ingestion
*disabled* unless a verification keyring is configured (`503 unavailable`).
Verified during the smoke test: the first attempt to POST a policy without
`--policy-keys-env` was refused, which is the intended behaviour.

**Loopback-only anonymous access.** With no token configured, requests from
non-loopback addresses are rejected; the token path is exercised by tests. This
means a careless `--host 0.0.0.0` does not instantly expose an unauthenticated
control plane, which matters because TLS is not in this milestone.

**Heartbeat `seq` instead of trust in `sent_at`.** Agent clocks drift and can be
manipulated. A monotonic counter lets the controller detect replays
(`duplicate: true`) and losses (`gap: n`) without depending on time.

**`run(max_cycles=...)` bounds attempts, not successes.** Found during the first
test run: counting successful beats let an unreachable controller spin forever.
The loop now stops after N attempts and reports `beats` (successes) separately
from `errors`, so "controller is down" is visible rather than hanging.

## 4. Deliberately not done

| Gap | Why it is safe to defer | Where it lands |
|---|---|---|
| TLS / mTLS agent identity | loopback-only default; no routable bind documented as supported | M2 |
| Ed25519 envelopes | HMAC proves the path; symmetric limitation documented | M2 |
| Persistence (registry, store, agent cache) | agents re-register on restart; state is rebuildable | M2 |
| Per-kind `spec` schemas and rule generation | `spec` is data only; nothing executes it yet | M3 |
| Enforcers (firewall/WAF/GPO) | agents currently apply nothing, so a bad `spec` cannot cause harm | M4 |
| LLM drafting | would be the least trustworthy component; must sit behind the compiler | M5 |

The ordering matters: each layer becomes able to *act* only after the layer that
*validates* it exists. That is why the enforcer is Milestone 4, not Milestone 2.

## 5. Open questions before Milestone 2

1. **Agent identity.** One shared mTLS CA per site, or per-agent certificates
   issued at enrolment? The latter needs an enrolment secret and a revocation
   story.
2. **Controller persistence.** SQLite is the obvious default (single file,
   transactional, no service to run). Postgres only if multi-controller is
   required early.
3. **Where the controller lives.** On-prem appliance vs. cloud. Changes the
   threat model for the controller's own credentials, not the agent protocol.
4. **First enforcement target.** The plan suggests WSUS (`CVE-2025-59287`) as the
   hybrid demo. That presupposes a Windows Server lab host with the role
   installed; confirm the lab inventory before Milestone 4, because the
   endpoint enforcer's design (WinAPI firewall service vs. Group Policy) depends
   on it.

## 6. Reproduce

```powershell
python -m unittest discover -s tests -t .     # 145 tests
python -m avds validate examples/policy.wsus.example.json
python -m avds controller --port 8081         # terminal 1
python -m avds agent --controller-url http://127.0.0.1:8081 `
  --agent-id lab-net-01 --type network --once # terminal 2
```
