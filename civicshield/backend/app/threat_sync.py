"""Threat intelligence feed sync: shared runner + scheduled background worker.

The HTTP endpoint and the scheduler both call ``run_threat_sync`` so real
OSV.dev / NVD / CISA KEV refresh and detection stay consistent.
"""
from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path
from typing import Any, Dict, Optional

from sqlalchemy.orm import Session

from app import detection, governance

_HERE = Path(__file__).resolve()
_DEFAULT_INTERVAL_HOURS = 6
_LOCK = threading.Lock()
_STARTED = False


def sync_file() -> Path:
    """Writable per-tenant threat-sync record."""
    from app import tenants as _tenants
    try:
        tenant = _tenants.get_tenant()
    except Exception:  # noqa: BLE001
        tenant = "live"
    filename = f"threat_sync_{tenant}.json"
    override = os.getenv("CIVICSHIELD_DATA_DIR")
    if override:
        return Path(override) / filename
    if os.getenv("VERCEL"):
        return Path("/tmp") / filename
    return _HERE.parent.parent / "data" / filename


def read_sync() -> Dict[str, Any]:
    try:
        return json.loads(sync_file().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def write_sync(record: Dict[str, Any]) -> Dict[str, Any]:
    path = sync_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(record, indent=2), encoding="utf-8")
    return record


def _audit(db: Session, actor: str, action: str, detail: str) -> None:
    try:
        from app.models.models import AuditEvent
        db.add(AuditEvent(actor=actor[:120], action=action[:120], detail=detail[:2000]))
        db.commit()
    except Exception:  # noqa: BLE001
        try:
            db.rollback()
        except Exception:
            pass


def run_threat_sync(db: Session, actor: str = "operator", force: bool = True) -> Dict[str, Any]:
    """Refresh real threat feeds (OSV.dev + NVD + CISA KEV + FIRST EPSS) and re-run detection.

    ``force=True`` bypasses short-lived caches so a scheduled/manual sync actually
    pulls fresh data instead of reusing stale OSV/NVD responses.
    """
    from app import vuln_intel
    from app.models.models import Asset
    started = time.time()
    assets = db.query(Asset).filter(Asset.retired == 0).all()
    seen: dict = {}
    for a in assets:
        ev = detection._evidence(a)
        os_name = (str((ev.get("os") or {}).get("name") or a.os_name or "")
                   if isinstance(ev.get("os"), dict) else str(a.os_name or ""))
        for p in vuln_intel.normalize_software(ev):
            eco = vuln_intel.osv_ecosystem_for(p, os_name)
            if not eco:
                continue
            seen[(eco, p["name"], p["version"])] = {**p, "osv_ecosystem": eco, "os_name": os_name}
    kev_ids, kev_info, kev_warn = vuln_intel.fetch_kev_ids()
    warnings: list = []
    findings, warns = vuln_intel.osv_query(list(seen.values()), os_name="",
                                           known_exploited_ids=kev_ids, force=force)
    warnings.extend(warns)
    if kev_warn:
        warnings.append(kev_warn)
    nvd_count = 0
    for a in assets:
        ev = detection._evidence(a)
        try:
            _nf, nwarns, ncount = vuln_intel.nvd_sync_windows(ev, kev_ids=kev_ids, force=force)
            warnings.extend(nwarns)
            nvd_count += int(ncount or 0)
        except Exception as exc:  # noqa: BLE001
            warnings.append(f"NVD scan failed: {type(exc).__name__}")
    # EPSS exploitation-probability enrichment for every CVE currently tracked.
    epss_meta: Dict[str, Any] = {}
    try:
        cve_ids = set()
        for adv in vuln_intel._advisories():
            if str(adv.id).startswith("CVE-"):
                cve_ids.add(adv.id)
            for alias in adv.aliases:
                if str(alias).startswith("CVE-"):
                    cve_ids.add(str(alias))
        for entry in (vuln_intel._load_cache().values()):
            if not isinstance(entry, dict):
                continue
            for compact in entry.get("vulns") or []:
                if not isinstance(compact, dict):
                    continue
                if str(compact.get("id") or "").startswith("CVE-"):
                    cve_ids.add(str(compact["id"]))
                for alias in compact.get("aliases") or []:
                    if str(alias).startswith("CVE-"):
                        cve_ids.add(str(alias))
        for entry in vuln_intel._load_nvd_cache().values():
            if isinstance(entry, dict):
                for adv in entry.get("advisories") or []:
                    if isinstance(adv, dict) and str(adv.get("id") or "").startswith("CVE-"):
                        cve_ids.add(str(adv["id"]))
        scores, epss_meta, epss_warns = vuln_intel.sync_epss(cve_ids, force=force)
        warnings.extend(epss_warns)
        epss_meta["requested"] = len(cve_ids)
        epss_meta["matched"] = len(scores)
    except Exception as exc:  # noqa: BLE001
        warnings.append(f"EPSS enrichment failed: {type(exc).__name__}")
    snap = vuln_intel.snapshot()
    record: Dict[str, Any] = {
        "started_at": started, "finished_at": time.time(),
        "triggered_by": str(actor or "operator")[:60],
        "forced_refresh": bool(force),
        "assets_scanned": len(assets),
        "packages_queried": len(seen),
        "osv_findings": len(findings),
        "osv_advisories": int(snap.get("osv_advisories") or 0),
        "nvd_advisories": int(nvd_count or snap.get("nvd_advisories") or 0),
        "kev_catalog": kev_info.get("catalog", ""),
        "kev_count": kev_info.get("count", 0),
        "epss_cached": int(snap.get("epss_cached") or 0),
        "epss_date": str(epss_meta.get("date") or snap.get("epss_date") or ""),
        "epss_matched": int(epss_meta.get("matched") or 0),
        "warnings": warnings,
        "ok": not warnings,
        "note": "" if not warnings else "Some feeds were incomplete; cached and curated advisories still apply.",
    }
    try:
        det = detection.run_detection(db, scope="all", actor=actor)
        record["detection_run_id"] = det.get("run_id")
        record["vulnerability_findings"] = det.get("vulnerabilities", 0)
    except Exception as exc:  # noqa: BLE001
        record["detection_error"] = type(exc).__name__
    return write_sync(record)


# ---------------------------------------------------------------------------
# Schedule configuration + background worker
# ---------------------------------------------------------------------------
def _interval_hours(db: Session) -> int:
    try:
        return max(0, min(168, int(float(governance.get_setting(
            db, "threats.auto_sync_hours", _DEFAULT_INTERVAL_HOURS)))))
    except (TypeError, ValueError):
        return _DEFAULT_INTERVAL_HOURS


def get_schedule(db: Session) -> Dict[str, Any]:
    hours = _interval_hours(db)
    rec = read_sync()
    try:
        last_finished = float(rec.get("finished_at") or 0)
    except (TypeError, ValueError):
        last_finished = 0.0
    try:
        last_attempt = float(governance.get_setting(db, "threats.last_scheduled_attempt", 0) or 0)
    except (TypeError, ValueError):
        last_attempt = 0.0
    next_due = (max(last_finished, last_finished) + hours * 3600) if hours > 0 and last_finished else (
        last_attempt + hours * 3600 if hours > 0 and last_attempt else 0.0)
    return {
        "interval_hours": hours,
        "enabled": hours > 0,
        "last_sync": rec or None,
        "last_finished_at": last_finished,
        "last_attempt_at": last_attempt,
        "next_due_at": next_due,
        "note": ("Scheduled feed sync is enabled; refreshes OSV.dev, NVD, CISA KEV and re-runs detection."
                 if hours > 0 else "Scheduled feed sync is disabled; use 'Scan feeds now' manually."),
    }


def update_schedule(db: Session, actor: str, interval_hours: int) -> Dict[str, Any]:
    if not isinstance(interval_hours, int) or isinstance(interval_hours, bool) or not (0 <= interval_hours <= 168):
        raise ValueError("interval_hours must be an integer between 0 and 168")
    governance.set_setting(db, "threats.auto_sync_hours", str(interval_hours), actor)
    _audit(db, actor, "threats.schedule.updated", f"interval_hours={interval_hours}")
    return get_schedule(db)


def _scheduler_loop() -> None:
    while True:
        try:
            time.sleep(30)
            if os.getenv("CIVICSHIELD_NO_THREADS", "").lower() in ("1", "true", "yes"):
                continue
            try:
                from app import tenants as _tenants
                tok = _tenants.set_tenant("live")
            except Exception:  # noqa: BLE001
                tok = None
            db = None
            try:
                from app.database import SessionLocal
                db = SessionLocal()
                hours = _interval_hours(db)
                if hours <= 0:
                    continue
                rec = read_sync()
                try:
                    last_finished = float(rec.get("finished_at") or 0)
                except (TypeError, ValueError):
                    last_finished = 0.0
                try:
                    last_attempt = float(governance.get_setting(db, "threats.last_scheduled_attempt", 0) or 0)
                except (TypeError, ValueError):
                    last_attempt = 0.0
                now = time.time()
                if now - last_attempt < 300:
                    continue  # cooldown between attempts
                if last_finished and (now - last_finished) < hours * 3600:
                    continue
                if not last_finished and last_attempt and (now - last_attempt) < hours * 3600:
                    continue
                governance.set_setting(db, "threats.last_scheduled_attempt", now, "threats-scheduler")
                run_threat_sync(db, actor="scheduler")
            except Exception:  # noqa: BLE001 - keep the scheduler alive
                if db is not None:
                    try:
                        db.rollback()
                    except Exception:
                        pass
            finally:
                if db is not None:
                    db.close()
                if tok is not None:
                    try:
                        from app import tenants as _tenants
                        _tenants.reset_tenant(tok)
                    except Exception:
                        pass
        except Exception:  # noqa: BLE001
            pass


def ensure_started() -> bool:
    global _STARTED
    if os.getenv("CIVICSHIELD_NO_THREADS", "").lower() in ("1", "true", "yes"):
        return False
    with _LOCK:
        if _STARTED:
            return True
        t = threading.Thread(target=_scheduler_loop, name="threat-sync-scheduler", daemon=True)
        t.start()
        _STARTED = True
    return True
