# CivicShield module gallery

Screenshots of the live CivicShield deployment (`https://84.12.76.63.sslip.io`),
covering every sidebar module. The **Live** environment shows only real assets,
agents, telemetry and vulnerabilities; the **Demo** tenant remains a seeded
fictional sandbox.

## Overview

Three-panel command center: Signal Sources, Exposure Overview, and Response
Queue, with active/resolved incident counts, threat-feed freshness, pending
response actions and real asset exposure.

![Overview](screenshots/modules/01-overview.png)

## Infrastructure Map

Dependency graph of the estate built from live records: assets, services,
verified links with provenance, staged imports and dropdown link creation.

![Infrastructure Map](screenshots/modules/02-infrastructure-map.png)

## Assets

Inventory of in-scope assets with hostname-first labels, OS/platform details,
evidence freshness, endpoint linkage and admin create/edit/retire actions.

![Assets](screenshots/modules/03-assets.png)

## Assessments

Deterministic detection runs against the 20 built-in controls plus CVE matching,
with run history, per-rule outcomes, optional OSV enrichment and JSON/CSV
exports.

![Assessments](screenshots/modules/04-assessments.png)

## Findings & Risk

Vulnerability and baseline triage queue with severity, CVSS/EPSS priority,
lifecycle states, NVD advisory links, one-click **Ask AI** and **Remediate**.

![Findings & Risk](screenshots/modules/05-findings.png)

## Attack Paths

Defensive reachability from entry points to high-value assets over verified
relationships, with per-hop assumptions, blast radius and **Exclude & re-run**
what-if comparisons.

![Attack Paths](screenshots/modules/06-attack-paths.png)

## Incident Response

Review queue for correlated incidents: severity and affected-host filters,
evidence summary, AI triage review, suggested actions, and an approve / reject /
revert workflow with full history.

![Incident Response](screenshots/modules/07-incident-response.png)

## Threat Intelligence

Live OSV.dev, NVD, CISA KEV and FIRST EPSS feeds correlated with the estate:
affected advisories, EPSS risk ranking, feed freshness, scheduled refresh and
forced sync.

![Threat Intelligence](screenshots/modules/08-threat-intelligence.png)

## Remediation

Finding-specific corrective plans with prerequisites, verification steps,
rollback and limitations, plus task ownership and full audit trail.

![Remediation](screenshots/modules/09-remediation.png)

## Recovery

RecoveryLab dependency-aware failure simulations with readiness scoring,
restoration order, per-run metrics and AI-generated recommendations.

![Recovery](screenshots/modules/10-recovery.png)

## AI Assistant

Conversational assistant grounded in live records (assets, findings, threats,
AiDR events, response actions and YARA rules). Write actions create a pending
approval task and execute only after explicit operator approval.

![AI Assistant](screenshots/modules/11-ai-assistant.png)

## AiDR — Overview

AiDR command center summarizing event volume, severity mix, recent incidents,
recent events and pending response actions across the SIEM/XDR pipeline.

![AiDR Overview](screenshots/modules/12-aidr-overview.png)

## AiDR — Readiness

AiDR control readiness console: overall coverage score, control across
integrations (detect, triage, respond, verify), integration control matrix,
per-integration evidence and gaps, priority integrations, and per-agent module
coverage. Scores are computed live from enrolled AVDS agents, event flow,
firewall snapshots, response actions, YARA, AI review, threat feeds and audit
records.

![AiDR Readiness](screenshots/modules/22-aidr-readiness.png)

## AiDR — Enforcement modes & High-alert

AiDR enforcement modes control how much autonomy the AI has: **Low — Monitor**
(advisory only, manual review, every action approved), **Moderate — Guarded**
(auto AI review, AI proposes actions, human approves), **High-alert —
Autonomous** (AI executes validated response actions without approval, signed,
audited and reversible), and **Custom** (choose auto-review, auto-execute
policy, allowed actions and minimum severity). High-alert turns the console
red, adds a persistent HIGH-ALERT banner, and arms autonomous action.

![AiDR High-alert mode](screenshots/modules/23-aidr-high-alert.png)

## AiDR — Events

Stream of real host and console security events collected by AVDS agents
(Linux journald/syslog, Windows Security/System/Defender) with filtering and
raw detail.

![AiDR Events](screenshots/modules/13-aidr-events.png)

## AiDR — Incidents

Correlated incidents with evidence timeline, AI triage review and linked
response actions.

![AiDR Incidents](screenshots/modules/14-aidr-incidents.png)

## AiDR — Detections

YARA rule management and detection scans over collected host artifacts, with
match results and severity context.

![AiDR Detections](screenshots/modules/15-aidr-detections.png)

## AiDR — Response

Staged response actions (`pending_approval` → approve queues signed
`RESPONSE_ACTION` → executed), with reject/revert and complete audit history.

![AiDR Response](screenshots/modules/16-aidr-response.png)

## AiDR — Firewall

Host firewall snapshots and Palo Alto NGFW-style policy management, including
live block/allow actions validated on enrolled endpoints.

![AiDR Firewall](screenshots/modules/17-aidr-firewall.png)

## Agent Team

AI security team registry with specialist capabilities, allowlists and
bounded investigation runs recorded against live records.

![Agent Team](screenshots/modules/18-agent-team.png)

## AVDS Agents

Centrally managed endpoint fleet: enrollment tokens, preconfigured installers,
agent status, typed allowlisted jobs, Live Terminal, module state, telemetry,
policies and update history.

![AVDS Agents](screenshots/modules/19-avds-agents.png)

## Reports

Posture review plus PDF, JSON and CSV exports for posture, threats, incidents,
assessments, recovery runs and the audit log.

![Reports](screenshots/modules/20-reports.png)

## Settings

Admin settings: user management, governance and protection policy, threat
sync schedule, role controls and demo-tenant management.

![Settings](screenshots/modules/21-settings.png)
