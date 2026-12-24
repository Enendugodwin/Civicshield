"""AiDR readiness: shows how much control AiDR has across connected integrations.

The score is computed live from the same records AiDR uses for detection,
triage and response: AVDS agents, security events, host firewall snapshots,
response actions, YARA rules, incidents/reviews, AI provider health, threat
intelligence freshness, console/auth audit events and declared gaps.
"""
from __future__ import annotations

import json
import time
from typing import Any, Dict, List

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.aidr.models import (
    AiDRFirewallSnapshot, AiDRReview, ResponseAction, SecurityEvent, YaraRule,
)
from app.models.models import AuditEvent, Incident

STAGES = ("detect", "triage", "respond", "verify")
STAGE_LABELS = {
    "detect": "Detect / Visibility",
    "triage": "Investigate / Triage",
    "respond": "Respond / Contain",
    "verify": "Verify / Audit",
}


def _json(value: Any, default: Any = None) -> Any:
    if isinstance(value, (dict, list)):
        return value
    try:
        return json.loads(value) if value else default
    except (ValueError, TypeError):
        return default


def _status(score: int, has_any: bool) -> str:
    if not has_any or score <= 0:
        return "missing"
    if score >= 80:
        return "connected"
    return "partial"


def _integration(
    *, ident: str, name: str, category: str, covers: List[str], score: int,
    caps: Dict[str, bool], evidence: List[str], metrics: Dict[str, Any],
    gaps: List[str], next_step: str, tab: str, description: str,
    status: str | None = None, has_any: bool | None = None,
) -> Dict[str, Any]:
    score = max(0, min(100, int(round(score))))
    if status is None:
        present = bool(has_any) if has_any is not None else score > 0
        status = _status(score, present)
    return {
        "id": ident, "name": name, "category": category, "description": description,
        "covers": covers,
        "capabilities": {s: bool(caps.get(s)) for s in STAGES},
        "score": score, "status": status, "grade": (
            "Operational" if status == "connected" else
            "Partial" if status == "partial" else "Gap"
        ),
        "evidence": evidence, "metrics": metrics, "gaps": gaps,
        "next_step": next_step, "tab": tab,
    }


def _fresh_feed(feed: Dict[str, Any]) -> bool:
    return bool(feed and feed.get("last_refreshed") and not feed.get("stale"))


def compute(db: Session) -> Dict[str, Any]:
    from app import vuln_intel
    from app.aidr import service as aidr_service

    now = time.time()
    day_ago = now - 86400

    settings = aidr_service.get_settings(db)
    mode = settings.get("mode", "moderate")

    # ------------------------------------------------------------ AVDS agents
    agents: List[Any] = []
    try:
        from app.avds.models import AVDSAgent
        from app.avds import service as avds_service
        agents = (db.query(AVDSAgent)
                  .filter(AVDSAgent.revoked == 0, AVDSAgent.status != "uninstalled")
                  .order_by(AVDSAgent.enrolled_at).all())
    except Exception:  # noqa: BLE001
        avds_service = None  # type: ignore[assignment]

    events_by_agent = {
        str(k or ""): int(v or 0)
        for k, v in (db.query(SecurityEvent.agent_id, func.count(SecurityEvent.id))
                     .filter(SecurityEvent.ts >= day_ago, SecurityEvent.agent_id != "")
                     .group_by(SecurityEvent.agent_id).all())
    }
    agent_rows: List[Dict[str, Any]] = []
    for ag in agents:
        try:
            mods = avds_service.agent_enabled_modules(ag) if avds_service else {}
        except Exception:  # noqa: BLE001
            mods = {}
        hb = float(getattr(ag, "last_heartbeat", 0) or 0)
        hb_age = max(0.0, now - hb) if hb else None
        online = (getattr(ag, "status", "") == "online" and not getattr(ag, "revoked", 0)
                  and (hb_age is not None and hb_age <= 150))
        ev24 = events_by_agent.get(str(ag.id), 0)
        row = {
            "id": ag.id, "name": ag.name or "", "hostname": ag.hostname or ag.name or ag.id,
            "os": (ag.os or "").lower(), "version": ag.agent_version or "",
            "online": online, "last_heartbeat_age": round(hb_age, 1) if hb_age is not None else None,
            "events_24h": ev24, "reporting": ev24 > 0,
            "edr": bool(mods.get("aidr.edr")), "firewall": bool(mods.get("aidr.firewall")),
            "response": bool(mods.get("aidr.response")),
        }
        row["score"] = int(round(
            (45 if online else 0) + (30 if ev24 > 0 else 0) +
            (15 if mods.get("aidr.edr") else 0) + (10 if mods.get("aidr.response") else 0)
        ))
        agent_rows.append(row)

    def _os_integration(os_name: str, ident: str, name: str, tab: str) -> Dict[str, Any]:
        pool = [a for a in agent_rows if a["os"] == os_name]
        total = len(pool)
        online = sum(1 for a in pool if a["online"])
        reporting = sum(1 for a in pool if a["reporting"])
        edr = sum(1 for a in pool if a["online"] and a["edr"])
        responding = sum(1 for a in pool if a["online"] and a["response"])
        events = sum(a["events_24h"] for a in pool)
        if total:
            score = 100 * (0.40 * online / total + 0.30 * reporting / total
                           + 0.15 * edr / total + 0.15 * responding / total)
        else:
            score = 0
        evidence = [
            f"{online}/{total} agents online" if total else "No agent enrolled",
            f"{reporting}/{total} reporting events in 24h",
            f"{events} security events collected in 24h",
        ]
        gaps: List[str] = []
        if total == 0:
            gaps.append(f"No {os_name.title()} AVDS agent enrolled — no endpoint visibility for this OS")
        if total and online < total:
            gaps.append(f"{total - online} agent(s) offline")
        if total and reporting < total:
            gaps.append(f"{total - reporting} agent(s) enrolled but not reporting events")
        if total and responding == 0:
            gaps.append("AiDR response module (aidr.response) is not enabled on any online agent")
        return _integration(
            ident=ident, name=name, category="Endpoint telemetry", covers=["detect", "triage"],
            score=score, caps={
                "detect": reporting > 0, "triage": reporting > 0,
                "respond": responding > 0 and any(a["response"] for a in pool),
                "verify": online > 0 and any(a["firewall"] or a["response"] for a in pool),
            },
            evidence=evidence,
            metrics={"agents": total, "online": online, "reporting": reporting,
                     "events_24h": events, "response_ready": responding},
            gaps=gaps, tab=tab,
            description=f"AVDS endpoint agent on {os_name} hosts (aidr.edr collection, response and firewall modules).",
            has_any=total > 0, status=(
                "connected" if total and score >= 80 else "partial" if total else "missing"),
            next_step=(f"Enroll a {os_name.title()} AVDS agent and enable aidr.edr"
                       if total == 0 else
                       "Restart offline agents or run Collect events" if (online < total or reporting < total)
                       else "Keep agents online and policy current"),
        )

    linux_int = _os_integration("linux", "avds_linux", "Linux endpoint agents", "events")
    windows_int = _os_integration("windows", "avds_windows", "Windows endpoint agents", "events")

    # --------------------------------------------------- firewall snapshots
    snaps = {s.agent_id: s for s in db.query(AiDRFirewallSnapshot).all()}
    fw_online = [a for a in agent_rows if a["online"] and a["firewall"]]
    supported = [s for s in snaps.values() if s.supported]
    fresh_snaps = [s for s in supported
                   if s.collected_at and (now - float(s.collected_at)) <= 86400]
    managed_rules = 0
    for s in supported:
        for rule in (_json(s.rules_json, []) or []):
            if isinstance(rule, dict) and rule.get("managed"):
                managed_rules += 1
    actions_all = db.query(ResponseAction).all()
    reverted_originals = {a.revert_of for a in actions_all if a.revert_of and a.status == "succeeded"}
    active_fw_actions = [a for a in actions_all
                         if a.action_type in ("firewall_block", "firewall_allow")
                         and a.status == "succeeded" and a.id not in reverted_originals]
    total_agents = len(agent_rows)
    if total_agents:
        fw_score = 100 * (
            0.45 * len(fw_online) / total_agents
            + 0.30 * len(supported) / total_agents
            + 0.25 * len(fresh_snaps) / total_agents
        )
    else:
        fw_score = 0
    fw_gaps: List[str] = []
    if total_agents == 0:
        fw_gaps.append("No AVDS agents enrolled — host firewall control is unavailable")
    elif not fw_online:
        fw_gaps.append("No online agent has the aidr.firewall module enabled")
    if fw_online and len(supported) < len(fw_online):
        fw_gaps.append(f"{len(fw_online) - len(supported)} host(s) have no supported firewall snapshot")
    if supported and len(fresh_snaps) < len(supported):
        fw_gaps.append(f"{len(supported) - len(fresh_snaps)} firewall snapshot(s) older than 24h")
    firewall_int = _integration(
        ident="firewall", name="Host firewall control", category="Response control",
        covers=["respond", "verify"], score=fw_score,
        caps={"detect": False, "triage": False,
              "respond": bool(fw_online), "verify": bool(fresh_snaps)},
        evidence=[
            f"{len(fw_online)}/{total_agents} responsibility-ready agents" if total_agents else "No agents enrolled",
            f"{len(supported)} supported snapshot(s), {len(fresh_snaps)} fresh (<24h)",
            f"{managed_rules} managed rule(s), {len(active_fw_actions)} active AiDR firewall rule action(s)",
        ],
        metrics={"agents": total_agents, "firewall_ready": len(fw_online),
                 "supported_snapshots": len(supported), "fresh_snapshots": len(fresh_snaps),
                 "managed_rules": managed_rules, "active_firewall_actions": len(active_fw_actions)},
        gaps=fw_gaps,
        next_step=("Enable aidr.firewall on an online agent and refresh its snapshot"
                   if not fw_online else "Refresh stale firewall snapshots"),
        tab="firewall",
        description="Observed host firewall policy plus managed NGFW-style allow/block rules executed by AVDS agents.",
        has_any=bool(fw_online or supported),
    )

    # ------------------------------------------------------ response actions
    resp_online = [a for a in agent_rows if a["online"] and a["response"]]
    succeeded = sum(1 for a in actions_all if a.status == "succeeded")
    failed = sum(1 for a in actions_all if a.status == "failed")
    pending = sum(1 for a in actions_all if a.status == "pending_approval")
    attempts = succeeded + failed
    success_rate = (succeeded / attempts) if attempts else (1.0 if resp_online else 0.0)
    resp_score = (0.60 * (len(resp_online) / total_agents) + 0.40 * success_rate) * 100 if total_agents else 0
    resp_gaps: List[str] = []
    if total_agents == 0:
        resp_gaps.append("No AVDS agents enrolled — no response executor")
    elif not resp_online:
        resp_gaps.append("No online agent has aidr.response enabled")
    if failed:
        resp_gaps.append(f"{failed} response action(s) failed — review the Response desk")
    if not actions_all and resp_online:
        resp_gaps.append("No response action has been executed yet")
    response_int = _integration(
        ident="response", name="Response execution", category="Response control",
        covers=["respond", "verify"], score=resp_score,
        caps={"detect": False, "triage": False,
              "respond": bool(resp_online), "verify": bool(actions_all or resp_online)},
        evidence=[
            f"{len(resp_online)}/{total_agents} agents ready to execute signed RESPONSE_ACTION jobs" if total_agents else "No agents enrolled",
            f"{succeeded} succeeded, {failed} failed, {pending} pending approval",
            f"AI enforcement mode: {settings.get('mode_label', mode)}",
        ],
        metrics={"agents": total_agents, "response_ready": len(resp_online),
                 "succeeded": succeeded, "failed": failed, "pending": pending,
                 "auto_approve_enabled": bool(settings.get("auto_approve_enabled"))},
        gaps=resp_gaps,
        next_step=("Enable aidr.response on an online agent" if not resp_online
                   else "Approve or revert pending actions from the Response desk"),
        tab="response",
        description="Signed response actions (block IP, kill process, quarantine file, isolate host) with approval workflow and revert.",
        has_any=bool(resp_online),
    )

    # --------------------------------------------------------------- YARA
    yara_total = db.query(func.count(YaraRule.id)).scalar() or 0
    yara_enabled = db.query(func.count(YaraRule.id)).filter(YaraRule.enabled == 1).scalar() or 0
    yara_events = (db.query(func.count(SecurityEvent.id))
                   .filter(SecurityEvent.ts >= day_ago,
                           (SecurityEvent.source == "yara") | (SecurityEvent.category == "yara"))
                   .scalar() or 0)
    yara_last_scan = 0.0
    try:
        from app.avds.models import AVDSJob
        last_job = (db.query(AVDSJob)
                    .filter(AVDSJob.job_type == "YARA_SCAN", AVDSJob.status == "succeeded")
                    .order_by(AVDSJob.updated_at.desc()).first())
        if last_job is not None:
            yara_last_scan = float(last_job.completed_at or last_job.updated_at or 0)
    except Exception:  # noqa: BLE001
        pass
    yara_scan_fresh = bool(yara_last_scan and (now - yara_last_scan) <= 86400)
    yara_score = (100 * yara_enabled / yara_total) if yara_total else 0
    yara_gaps: List[str] = []
    if yara_total == 0:
        yara_gaps.append("No YARA rules loaded")
    elif yara_enabled < yara_total:
        yara_gaps.append(f"{yara_total - yara_enabled} YARA rule(s) disabled")
    if yara_enabled and not yara_scan_fresh:
        yara_gaps.append("No YARA file scan completed in the last 24h — scheduled scan will run automatically")
        yara_score = min(yara_score, 85)
    yara_int = _integration(
        ident="yara", name="YARA file scanning", category="Detection",
        covers=["detect", "triage"], score=yara_score,
        caps={"detect": yara_enabled > 0, "triage": yara_enabled > 0,
              "respond": yara_enabled > 0, "verify": yara_enabled > 0},
        evidence=[
            f"{yara_enabled}/{yara_total} built-in / custom rules enabled",
            f"{yara_events} YARA match event(s) in 24h · last scan "
            + (f"{round((now - yara_last_scan) / 60)}m ago" if yara_last_scan else "never"),
        ],
        metrics={"rules_enabled": int(yara_enabled), "rules_total": int(yara_total),
                 "matches_24h": int(yara_events),
                 "last_scan_at": yara_last_scan,
                 "scan_fresh_24h": yara_scan_fresh},
        gaps=yara_gaps,
        next_step=("Scheduled YARA scan is automatic (every 12h) — run one now from Detection / YARA"
                   if yara_enabled and not yara_scan_fresh else
                   "Keep YARA rules enabled and scans scheduled" if yara_enabled
                   else "Enable or seed YARA rules"),
        tab="detections",
        description="Allowlisted YARA rules scanned on enrolled hosts; matches become AiDR events and correlate into incidents.",
        has_any=bool(yara_enabled),
    )

    # ----------------------------------------------------------- correlation
    corr_rules = len(aidr_service.detections_catalog())
    inc_total = db.query(func.count(Incident.id)).filter(Incident.source == "aidr").scalar() or 0
    inc_open = (db.query(func.count(Incident.id))
                .filter(Incident.source == "aidr", ~Incident.status.in_(("resolved", "closed")))
                .scalar() or 0)
    events_24h = db.query(func.count(SecurityEvent.id)).filter(SecurityEvent.ts >= day_ago).scalar() or 0
    events_total = db.query(func.count(SecurityEvent.id)).scalar() or 0
    if corr_rules and events_24h:
        corr_score = 100 if inc_total else 85
    elif corr_rules:
        corr_score = 45
    else:
        corr_score = 0
    corr_gaps: List[str] = []
    if events_24h == 0:
        corr_gaps.append("No security events in the last 24h — correlation has no live input")
    corr_int = _integration(
        ident="correlation", name="Correlation engine", category="Detection",
        covers=["detect", "triage"], score=corr_score,
        caps={"detect": bool(corr_rules and events_24h), "triage": bool(inc_total or events_24h),
              "respond": False, "verify": bool(inc_total or events_total)},
        evidence=[f"{corr_rules} correlation detections active",
                  f"{events_24h} events in 24h ({events_total} total)",
                  f"{inc_total} AiDR incident(s): {inc_open} open"],
        metrics={"correlation_rules": corr_rules, "events_24h": int(events_24h),
                 "events_total": int(events_total), "incidents": int(inc_total),
                 "open_incidents": int(inc_open)},
        gaps=corr_gaps,
        next_step="Collect events or tune correlation rules in Detections",
        tab="detections",
        description="Behavioral correlation rules turn collected events into incidents with evidence and suggested response actions.",
        has_any=bool(corr_rules),
    )

    # -------------------------------------------------------------- AI triage
    ai_available = False
    ai_mode = "unavailable"
    ai_model = ""
    try:
        from app.ai.ai_service import status as ai_status
        st = ai_status() or {}
        ai_available = bool(st.get("model_available"))
        ai_mode = str(st.get("mode") or ("live" if ai_available else "offline-fallback"))
        ai_model = str(st.get("model_id") or st.get("provider") or "")
    except Exception:  # noqa: BLE001
        pass
    reviewed = (db.query(func.count(Incident.id))
                .filter(Incident.source == "aidr", Incident.ai_status == "reviewed")
                .scalar() or 0)
    pending_reviews = (db.query(func.count(Incident.id))
                       .filter(Incident.source == "aidr",
                               Incident.ai_status.in_(("pending", "")),
                               ~Incident.status.in_(("resolved", "closed")))
                       .scalar() or 0)
    reviews_total = db.query(func.count(AiDRReview.id)).scalar() or 0
    review_ratio = 1.0 if inc_total == 0 else reviewed / inc_total
    ai_score = ((50 if ai_available else 20)
                + (25 if settings.get("auto_review") else 0)
                + 25 * review_ratio)
    ai_gaps: List[str] = []
    if not ai_available:
        ai_gaps.append("AI model is offline — deterministic fallback review only")
    if not settings.get("auto_review"):
        ai_gaps.append("Auto AI review is disabled for new incidents")
    if pending_reviews:
        ai_gaps.append(f"{pending_reviews} open incident(s) awaiting AI review")
    ai_int = _integration(
        ident="ai_triage", name="AI triage & review", category="Reasoning",
        covers=["triage", "verify"], score=ai_score,
        caps={"detect": False, "triage": ai_available and bool(reviews_total or inc_total or settings.get("auto_review")),
              "respond": bool(settings.get("auto_approve_enabled")),
              "verify": bool(reviews_total)},
        evidence=[
            f"Model: {'live' if ai_available else 'offline fallback'}"
            + (f" ({ai_model})" if ai_model else ""),
            f"Auto-review {'enabled' if settings.get('auto_review') else 'disabled'} · "
            f"enforcement {settings.get('mode_label', mode)}",
            f"{reviewed}/{inc_total} incident(s) reviewed; {reviews_total} review record(s)",
        ],
        metrics={"available": ai_available, "provider_mode": ai_mode, "model": ai_model,
                 "auto_review": bool(settings.get("auto_review")),
                 "reviewed": int(reviewed), "incidents": int(inc_total),
                 "pending_reviews": int(pending_reviews), "reviews": int(reviews_total)},
        gaps=ai_gaps,
        next_step=("Restore the AI provider configuration" if not ai_available
                   else "Review pending incidents or switch enforcement mode in Response"),
        tab="incidents",
        description="Grounded incident review, MITRE mapping, suggested actions and confidence scoring (live model with deterministic fallback).",
        has_any=bool(ai_available or settings.get("auto_review")),
        status="connected" if ai_available and settings.get("auto_review") and ai_score >= 80
        else "partial" if ai_available or settings.get("auto_review") else "missing",
    )

    # ----------------------------------------------------- threat intelligence
    feed_name = "Threat intelligence"
    th_gaps: List[str] = []
    th_evidence: List[str] = []
    th_metrics: Dict[str, Any] = {}
    fresh_count = 0
    try:
        snap = vuln_intel.snapshot() or {}
        fresh = snap.get("freshness") or {}
        osv = fresh.get("osv") or {}
        nvd = fresh.get("nvd") or {}
        epss = fresh.get("epss") or {}
        checks = [
            ("OSV.dev", osv, snap.get("osv_advisories", 0)),
            ("NVD", nvd, snap.get("nvd_advisories", 0)),
            ("FIRST EPSS", epss, snap.get("epss_cached", 0)),
        ]
        for label, info, count in checks:
            # EPSS reports fetched_at instead of last_refreshed, so rely on the
            # shared stale flag plus a non-empty cache count.
            refreshed = bool(info and (info.get("last_refreshed") or info.get("fetched_at") or info.get("age_seconds") is not None))
            ok = bool(info and refreshed and not info.get("stale") and count)
            if ok:
                fresh_count += 1
            age = info.get("age_seconds") if isinstance(info, dict) else None
            if age is not None:
                age_txt = f"{round(age / 3600, 1)}h ago"
            else:
                age_txt = "never"
            th_evidence.append(f"{label}: {count} records · refreshed {age_txt}")
            if not ok or not count:
                th_gaps.append(f"{label} feed is stale or empty")
        th_metrics = {
            "osv_advisories": snap.get("osv_advisories", 0),
            "nvd_advisories": snap.get("nvd_advisories", 0),
            "epss_cached": snap.get("epss_cached", 0),
            "feeds_fresh": fresh_count,
            "feeds_total": 3,
        }
        # KEV is delivered with the NVD/OSV refresh; surface it when sync-status has a record.
        try:
            from app.main import _read_sync  # late import: avoids circular import at module load
            rec = _read_sync() or {}
            if rec.get("kev_count"):
                th_evidence.append(f"CISA KEV catalog {rec.get('kev_catalog') or ''}: {rec.get('kev_count')} known-exploited CVEs")
        except Exception:  # noqa: BLE001
            pass
    except Exception as exc:  # noqa: BLE001
        th_gaps.append(f"Threat feed status unavailable ({type(exc).__name__})")
    th_score = 100 * fresh_count / 3
    threat_int = _integration(
        ident="threat_intel", name="Threat intelligence feeds", category="Context",
        covers=["detect", "triage", "verify"], score=th_score,
        caps={"detect": fresh_count > 0, "triage": fresh_count >= 2,
              "respond": False, "verify": fresh_count == 3},
        evidence=th_evidence or ["No feed cache found"],
        metrics=th_metrics, gaps=th_gaps,
        next_step="Run Force sync from Threat Intelligence", tab="threats",
        description="Live OSV.dev, NVD, CISA KEV and FIRST EPSS enrichment for exposure ranking and incident context.",
        has_any=fresh_count > 0, status=(
            "connected" if fresh_count == 3 else "partial" if fresh_count else "missing"),
    )

    # ------------------------------------------------- console / audit trail
    source_counts = dict(db.query(SecurityEvent.source, func.count(SecurityEvent.id))
                         .filter(SecurityEvent.ts >= day_ago).group_by(SecurityEvent.source).all())
    console_events = sum(int(v or 0) for k, v in source_counts.items()
                         if str(k or "").lower().startswith("console"))
    audit_24h = (db.query(func.count(AuditEvent.id))
                 .filter(AuditEvent.ts >= day_ago).scalar() or 0) if hasattr(AuditEvent, "ts") else 0
    audit_total = db.query(func.count(AuditEvent.id)).scalar() or 0
    console_score = 0
    if console_events and audit_total:
        console_score = 100
    elif console_events:
        console_score = 75
    elif audit_total:
        console_score = 50
    console_gaps: List[str] = []
    if not console_events:
        console_gaps.append("No console authentication events in 24h")
    if not audit_total:
        console_gaps.append("No audit trail records")
    console_int = _integration(
        ident="console_audit", name="Console auth & audit trail", category="Verification",
        covers=["detect", "verify"], score=console_score,
        caps={"detect": console_events > 0, "triage": False, "respond": False,
              "verify": audit_total > 0},
        evidence=[f"{console_events} console auth/security event(s) in 24h",
                  f"{audit_24h} audit event(s) in 24h · {audit_total} total"],
        metrics={"console_events_24h": int(console_events),
                 "audit_events_24h": int(audit_24h), "audit_events_total": int(audit_total)},
        gaps=console_gaps,
        next_step="Sign in / out or trigger an audited operator action to verify the trail",
        tab="events",
        description="Console authentication events feed correlation while the append-only audit log records every AiDR decision and action.",
        has_any=bool(console_events or audit_total),
    )

    # ------------------------------------------------------- declared gaps
    cloud_int = _integration(
        ident="cloud_identity", name="Cloud & identity control plane", category="Gap — not integrated",
        covers=["detect", "triage", "respond"], score=0,
        caps={"detect": False, "triage": False, "respond": False, "verify": False},
        evidence=["No Entra ID / Microsoft 365 / AWS / Azure connector configured"],
        metrics={"connected": False},
        gaps=["No cloud/identity audit-log ingestion — ARTEX abuses service principals, OAuth callbacks and cloud APIs"],
        next_step="Planned: ingest identity + cloud control-plane logs (Entra/AWS/Azure) into AiDR",
        tab="events",
        description="Identity and cloud control-plane telemetry is not connected; AiDR cannot see cloud credential abuse or role changes yet.",
        has_any=False, status="missing",
    )
    web_int = _integration(
        ident="web_access_logs", name="Web / API access logs & WAF", category="Gap — not integrated",
        covers=["detect", "triage"], score=0,
        caps={"detect": False, "triage": False, "respond": False, "verify": False},
        evidence=["No reverse proxy / WAF / IIS / nginx access-log connector configured"],
        metrics={"connected": False},
        gaps=["No HTTP access-log ingestion — ARTEX machine-speed probing bursts are not visible here yet"],
        next_step="Planned: ingest Caddy/nginx/IIS/WAF access logs and add burst correlation rules",
        tab="events",
        description="Web tier request telemetry is not connected; ARTEX reconnaissance and exploitation bursts happen in this blind spot.",
        has_any=False, status="missing",
    )
    dlp_int = _integration(
        ident="dlp_egress", name="DLP & egress telemetry", category="Gap — not integrated",
        covers=["detect", "respond"], score=0,
        caps={"detect": False, "triage": False, "respond": False, "verify": False},
        evidence=["No DLP module or egress proxy / DNS flow connector configured"],
        metrics={"connected": False},
        gaps=["Secret-read and webhook/OAST egress detection is limited to endpoint logs; no DLP enforcement yet"],
        next_step="Planned: add a DLP agent module and egress/proxy telemetry",
        tab="firewall",
        description="Data-loss-prevention and egress telemetry is not connected; exfiltration attempts rely on firewall/endpoint visibility only.",
        has_any=False, status="missing",
    )

    integrations = [
        linux_int, windows_int, firewall_int, response_int, yara_int, corr_int,
        ai_int, threat_int, console_int, cloud_int, web_int, dlp_int,
    ]

    overall_score = int(round(sum(i["score"] for i in integrations) / max(1, len(integrations))))
    connected = sum(1 for i in integrations if i["status"] == "connected")
    partial = sum(1 for i in integrations if i["status"] == "partial")
    missing = sum(1 for i in integrations if i["status"] == "missing")

    layers = {}
    for stage in STAGES:
        relevant = [i for i in integrations if stage in i["covers"]]
        covered = [i for i in relevant if i["capabilities"].get(stage)]
        score = int(round(sum(i["score"] for i in relevant) / max(1, len(relevant))))
        layers[stage] = {
            "score": score,
            "label": STAGE_LABELS[stage],
            "ready": len(covered),
            "relevant": len(relevant),
            "status": "connected" if score >= 80 else "partial" if score > 0 else "missing",
        }

    if overall_score >= 85:
        grade = "Operational"
        grade_tone = "#22c55e"
    elif overall_score >= 60:
        grade = "Partial coverage"
        grade_tone = "#facc15"
    else:
        grade = "Limited coverage"
        grade_tone = "#fb923c"

    priorities = sorted(
        integrations, key=lambda i: (i["score"], 0 if i["status"] == "missing" else 1)
    )
    priority_items = []
    for i in priorities[:5]:
        if i["status"] == "connected" and i["score"] >= 95:
            continue
        priority_items.append({
            "id": i["id"], "name": i["name"], "status": i["status"],
            "score": i["score"], "tab": i["tab"],
            "gap": (i["gaps"][0] if i["gaps"] else (
                f"Control score {i['score']}% — keep telemetry fresh")),
            "next_step": i["next_step"],
        })

    return {
        "generated_at": now,
        "overall": {
            "score": overall_score, "grade": grade, "tone": grade_tone,
            "connected": connected, "partial": partial, "missing": missing,
            "total": len(integrations),
            "layers": layers,
        },
        "mode": {
            "id": mode, "label": settings.get("mode_label", mode),
            "short": settings.get("mode_short", mode),
            "tone": settings.get("mode_tone", "#facc15"),
            "description": settings.get("mode_description", ""),
            "high_alert": bool(settings.get("high_alert")),
            "auto_approve_enabled": bool(settings.get("auto_approve_enabled")),
            "auto_approve_actions": settings.get("auto_approve_actions", []),
            "auto_approve_min_severity": settings.get("auto_approve_min_severity", "high"),
        },
        "integrations": integrations,
        "priorities": priority_items,
        "agents": agent_rows,
        "events_24h": int(events_24h),
        "source_24h": {str(k or "agent"): int(v or 0) for k, v in source_counts.items()},
    }
