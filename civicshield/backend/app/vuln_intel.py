"""Vulnerability intelligence for CivicShield detection.

Two evidence sources:
  1. A bundled, versioned advisory snapshot of real high-impact CVEs (offline,
     deterministic, used by the demo and by tests).
  2. Optional live OSV.dev enrichment for language packages (Maven, npm, PyPI,
     Go, crates.io, NuGet, RubyGems, Packagist). Disabled by default so a demo
     without internet still produces the same result.

A version match is evidence to investigate, not proof of exploitability. Every
match carries its source, confidence and limitation so the UI can show them.
"""
from __future__ import annotations

import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import concurrent.futures
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

_HERE = Path(__file__).resolve()
_ROOT = _HERE.parents[2]  # civicshield/
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

import baseline_guard  # noqa: E402

ADVISORY_PATH = _HERE.parent / "advisories.json"
CACHE_FILENAME = "osv_cache.json"


def default_cache_path() -> Path:
    """Writable location for the OSV response cache.

    Same serverless constraint as fixpilot_store: the package-data default
    is read-only on Vercel, so saving enrichment results would raise and
    turn online detection runs into HTTP 500s.
    """
    override = os.environ.get("CIVICSHIELD_DATA_DIR")
    if override:
        return Path(override) / CACHE_FILENAME
    if os.environ.get("VERCEL"):
        return Path("/tmp") / CACHE_FILENAME
    return _HERE.parents[1] / "data" / CACHE_FILENAME


def _env_int(name: str, default: int) -> int:
    try:
        return max(60, int(float(os.environ.get(name, "") or default)))
    except (TypeError, ValueError):
        return default


CACHE_PATH = default_cache_path()
CACHE_TTL_SECONDS = _env_int("CIVICSHIELD_OSV_CACHE_TTL_SECONDS", 24 * 3600)
OSV_CACHE_SCHEMA = 5
OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_CACHE_FILENAME = "nvd_cache.json"
NVD_CACHE_TTL_SECONDS = _env_int("CIVICSHIELD_NVD_CACHE_TTL_SECONDS", 24 * 3600)
EPSS_API_URL = "https://api.first.org/data/v1/epss"
EPSS_CACHE_FILENAME = "epss_cache.json"
EPSS_CACHE_TTL_SECONDS = _env_int("CIVICSHIELD_EPSS_CACHE_TTL_SECONDS", 12 * 3600)


def nvd_cache_path() -> Path:
    return default_cache_path().parent / NVD_CACHE_FILENAME


_NVD_CACHE: Optional[Dict[str, Any]] = None
_NVD_CACHE_MTIME: Optional[int] = None


def _load_nvd_cache() -> Dict[str, Any]:
    """Load the NVD cache once and reuse it until the file changes.

    Detection calls snapshot() for every emitted finding; without memoizing,
    an endpoint with dozens of findings re-parsed the whole cache hundreds of
    times and stalled the request.
    """
    global _NVD_CACHE, _NVD_CACHE_MTIME
    path = nvd_cache_path()
    try:
        mtime = path.stat().st_mtime_ns
    except OSError:
        _NVD_CACHE, _NVD_CACHE_MTIME = {}, None
        return _NVD_CACHE  # type: ignore[return-value]
    if _NVD_CACHE is not None and _NVD_CACHE_MTIME == mtime:
        return _NVD_CACHE
    try:
        with path.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
            _NVD_CACHE = data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        _NVD_CACHE = {}
    _NVD_CACHE_MTIME = mtime
    return _NVD_CACHE  # type: ignore[return-value]


def _save_nvd_cache(cache: Dict[str, Any]) -> None:
    global _NVD_CACHE, _NVD_CACHE_MTIME
    _NVD_CACHE = cache
    try:
        path = nvd_cache_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8") as fh:
            json.dump(cache, fh)
        try:
            _NVD_CACHE_MTIME = path.stat().st_mtime_ns
        except OSError:
            _NVD_CACHE_MTIME = None
    except OSError:
        pass


# ------------------------------------------------------------------- EPSS ---
_EPSS_CACHE: Optional[Dict[str, Any]] = None


def epss_cache_path() -> Path:
    return default_cache_path().parent / EPSS_CACHE_FILENAME


def _load_epss_cache() -> Dict[str, Any]:
    global _EPSS_CACHE
    if _EPSS_CACHE is not None:
        return _EPSS_CACHE
    try:
        with epss_cache_path().open("r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, json.JSONDecodeError):
        data = {}
    if not isinstance(data, dict):
        data = {}
    data.setdefault("scores", {})
    _EPSS_CACHE = data
    return data


def _save_epss_cache(cache: Dict[str, Any]) -> None:
    global _EPSS_CACHE
    _EPSS_CACHE = cache
    try:
        path = epss_cache_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8") as fh:
            json.dump(cache, fh)
    except OSError:
        pass


def epss_scores() -> Dict[str, Dict[str, Any]]:
    return dict(_load_epss_cache().get("scores") or {})


def epss_meta() -> Dict[str, Any]:
    cache = _load_epss_cache()
    now = time.time()
    ts = float(cache.get("ts") or 0)
    scores = cache.get("scores") or {}
    return {
        "cached": len(scores),
        "fetched_at": ts,
        "age_seconds": round(now - ts, 1) if ts else None,
        "ttl_seconds": EPSS_CACHE_TTL_SECONDS,
        "stale": bool(ts and now - ts > EPSS_CACHE_TTL_SECONDS),
        "score_date": str(cache.get("date") or ""),
    }


def sync_epss(cve_ids: Iterable[str], force: bool = False, timeout: float = 20.0
              ) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, Any], List[str]]:
    """Fetch FIRST.org EPSS exploitation-probability scores for CVE ids (batched, cached)."""
    ids = sorted({str(c).strip().upper() for c in cve_ids
                  if str(c).strip().upper().startswith("CVE-")})
    cache = _load_epss_cache()
    now = time.time()
    ts = float(cache.get("ts") or 0)
    warnings: List[str] = []
    if not force and ts and (now - ts) < EPSS_CACHE_TTL_SECONDS:
        scores = cache.get("scores") or {}
        return {c: scores[c] for c in ids if c in scores}, {
            "date": cache.get("date", ""), "fetched": 0, "cached": len(scores)}, warnings
    scores = dict(cache.get("scores") or {})
    fetched = 0
    dates: List[str] = []
    for off in range(0, len(ids), 100):
        chunk = ids[off:off + 100]
        url = EPSS_API_URL + "?" + urllib.parse.urlencode({"cve": ",".join(chunk)})
        try:
            payload = _http_json(url, None, timeout)
        except Exception as exc:  # noqa: BLE001
            warnings.append(f"FIRST EPSS unavailable: {type(exc).__name__}")
            continue
        for row in (payload or {}).get("data") or []:
            cid = str(row.get("cve") or "").strip().upper()
            if not cid:
                continue
            try:
                epss = float(row.get("epss") or 0)
                pct = float(row.get("percentile") or 0)
            except (TypeError, ValueError):
                continue
            scores[cid] = {"epss": epss, "percentile": pct,
                           "date": str(row.get("date") or "")[:20]}
            fetched += 1
            if row.get("date"):
                dates.append(str(row["date"]))
    if fetched or not cache:
        cache = {"ts": now, "date": max(dates) if dates else str(cache.get("date") or ""),
                 "scores": scores}
        _save_epss_cache(cache)
        meta = {"date": cache.get("date", ""), "fetched": fetched, "cached": len(scores)}
    else:
        meta = {"date": cache.get("date", ""), "fetched": 0, "cached": len(cache.get("scores") or {})}
    if warnings and not fetched:
        warnings.append("EPSS cache retained; scores may be stale.")
    return {c: scores[c] for c in ids if c in scores}, meta, warnings


def _epss_lookup(candidates: Iterable[str], scores: Optional[Dict[str, Dict[str, Any]]] = None) -> Dict[str, Any]:
    table = scores if scores is not None else _load_epss_cache().get("scores") or {}
    best: Optional[Dict[str, Any]] = None
    for cid in candidates:
        c = str(cid or "").strip().upper()
        row = table.get(c)
        if not row:
            continue
        if best is None or float(row.get("epss") or 0) > float(best.get("epss") or 0):
            best = {"cve": c, **row}
    return best or {}

_OSV_ECOSYSTEMS = {
    "maven": "Maven",
    "npm": "npm",
    "pypi": "PyPI",
    "pip": "PyPI",
    "go": "Go",
    "golang": "Go",
    "crates.io": "crates.io",
    "cargo": "crates.io",
    "nuget": "NuGet",
    "rubygems": "RubyGems",
    "packagist": "Packagist",
}


def osv_ecosystem_for(pkg: Dict[str, Any], os_name: str = "") -> Optional[str]:
    """Map an installed package to the OSV.dev ecosystem name."""
    eco = str((pkg or {}).get("ecosystem") or "").strip().lower()
    if eco in _OSV_ECOSYSTEMS:
        return _OSV_ECOSYSTEMS[eco]
    text = f"{os_name or ''} {pkg.get('os_name') or ''}".lower()
    if eco in ("deb", "dpkg", "ubuntu", "debian"):
        m = re.search(r"ubuntu\s+(\d{2}\.\d{2})", text)
        if m:
            ver = m.group(1)
            return f"Ubuntu:{ver}:LTS" if ver.endswith(".04") else f"Ubuntu:{ver}"
        m = re.search(r"debian(?:\s+gnu/linux)?\s+(\d+)", text)
        if m:
            return f"Debian:{m.group(1)}"
        return None
    if eco in ("rpm", "redhat", "rhel", "rocky", "almalinux", "centos"):
        m = re.search(r"(?:red hat|rhel|rocky|alma|centos)[^0-9]*(\d+)", text)
        if m:
            return f"Red Hat:enterprise_linux:{m.group(1)}"
        return None
    if eco in ("apk", "alpine"):
        m = re.search(r"alpine(?:\s+linux)?\s*v?(\d+\.\d+)", text)
        if m:
            return f"Alpine:v{m.group(1)}"
    return None


def fetch_kev_ids(timeout: float = 8.0) -> Tuple[set, Dict[str, Any], str]:
    """Fetch the CISA Known Exploited Vulnerabilities catalog (best effort)."""
    req = urllib.request.Request(KEV_URL, headers={"User-Agent": "CivicShield/1.1"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        ids = {str(v.get("cveID") or "").strip() for v in (data.get("vulnerabilities") or []) if v.get("cveID")}
        return ids, {"catalog": data.get("catalogVersion", ""), "count": len(ids)}, ""
    except Exception as exc:  # noqa: BLE001
        return set(), {}, f"CISA KEV unavailable: {type(exc).__name__}"


@dataclass(frozen=True)
class Advisory:
    id: str
    title: str
    product: str
    aliases: Tuple[str, ...]
    ecosystem: str
    affected: str
    fixed: str
    severity: str
    cvss: float
    known_exploited: bool
    exploit_available: bool
    confidence: str
    published: str
    source: str
    url: str
    limitation: str

    def matches_product(self, name: str) -> bool:
        n = (name or "").strip().lower()
        if not n:
            return False
        names = {self.product.lower(), *(a.lower() for a in self.aliases)}
        if n in names:
            return True
        # Package names often carry a suffix (openssh-server-8.2p1) or a path.
        return any(n.endswith("-" + x) or n.endswith("/" + x) or n.startswith(x + "@")
                   for x in names)


@dataclass
class VulnMatch:
    advisory: Advisory
    package: str
    version: str
    confidence: str
    source: str = ""
    url: str = ""
    limitation: str = ""

    def as_finding(self, asset_id: str) -> baseline_guard.Finding:
        a = self.advisory
        snap = snapshot()["snapshot"]
        detail = (
            f"{a.title}. Declared software {self.package} {self.version} falls within "
            f"the affected range ({a.affected}); fixed in {a.fixed}."
        )
        evidence = (
            f"software:{self.package}@{self.version};"
            f"advisory:{self.source or a.source};"
            f"snapshot:{snap}"
        )
        return baseline_guard.Finding(
            rule_id=a.id,
            rule_version=f"advisory-{snap}",
            rule_name=a.title,
            category="vulnerability",
            severity=a.severity,
            outcome="FAIL",
            confidence=self.confidence,
            asset_id=str(asset_id),
            evidence_ref=evidence,
            detail=detail,
            remediation=(
                f"Upgrade {a.product} to {a.fixed} or later, following the vendor advisory. "
                f"Compensating control until patched: {self.limitation}"
            ),
        )


_ADVISORIES: Optional[List[Advisory]] = None
_OSV_CACHE: Optional[Dict[str, Any]] = None


def osv_cache_stats() -> Dict[str, Any]:
    cache = _load_cache()
    keys = [k for k in cache if not str(k).startswith("__")]
    ids = set()
    stamps = []
    for k in keys:
        entry = cache.get(k) or {}
        if int(entry.get("schema", 0) or 0) >= OSV_CACHE_SCHEMA:
            try:
                stamps.append(float(entry.get("ts") or 0))
            except (TypeError, ValueError):
                pass
            for v in entry.get("vulns") or []:
                if isinstance(v, dict) and v.get("id"):
                    ids.add(str(v["id"]))
    return {"osv_cache_entries": len(keys), "osv_advisories": len(ids),
            "oldest_ts": min(stamps) if stamps else 0.0,
            "newest_ts": max(stamps) if stamps else 0.0}


def nvd_cache_count() -> int:
    cache = _load_nvd_cache()
    ids = set()
    stamps = []
    for entry in cache.values():
        if isinstance(entry, dict):
            try:
                stamps.append(float(entry.get("ts") or 0))
            except (TypeError, ValueError):
                pass
            for a in entry.get("advisories") or []:
                if isinstance(a, dict) and a.get("id"):
                    ids.add(str(a["id"]))
    return len(ids)


def _nvd_cache_meta() -> Dict[str, Any]:
    cache = _load_nvd_cache()
    stamps = []
    for entry in cache.values():
        if isinstance(entry, dict) and entry.get("ts"):
            try:
                stamps.append(float(entry["ts"]))
            except (TypeError, ValueError):
                pass
    return {"newest_ts": max(stamps) if stamps else 0.0,
            "oldest_ts": min(stamps) if stamps else 0.0}


def snapshot() -> Dict[str, Any]:
    raw = _load_raw()
    stats = osv_cache_stats()
    nvd_meta = _nvd_cache_meta()
    epss = epss_meta()
    now = time.time()
    osv_newest = float(stats.get("newest_ts") or 0)
    nvd_newest = float(nvd_meta.get("newest_ts") or 0)
    return {
        "snapshot": raw.get("snapshot", "unknown"),
        "source": "OSV.dev + curated CVE catalog (NVD / CISA KEV / EPSS)",
        "count": len(_advisories()),
        "curated_count": len(_advisories()),
        "osv_advisories": stats["osv_advisories"],
        "osv_cache_entries": stats["osv_cache_entries"],
        "nvd_advisories": nvd_cache_count(),
        "online_enrichment": "OSV.dev + NVD + CISA KEV + FIRST EPSS",
        "freshness": {
            "now": now,
            "osv": {"last_refreshed": osv_newest,
                    "age_seconds": round(now - osv_newest, 1) if osv_newest else None,
                    "ttl_seconds": CACHE_TTL_SECONDS,
                    "stale": (not osv_newest) or (now - osv_newest > CACHE_TTL_SECONDS),
                    "entries": stats["osv_cache_entries"], "advisories": stats["osv_advisories"]},
            "nvd": {"last_refreshed": nvd_newest,
                    "age_seconds": round(now - nvd_newest, 1) if nvd_newest else None,
                    "ttl_seconds": NVD_CACHE_TTL_SECONDS,
                    "stale": (not nvd_newest) or (now - nvd_newest > NVD_CACHE_TTL_SECONDS),
                    "advisories": nvd_cache_count()},
            "epss": epss,
        },
        "epss_cached": epss.get("cached", 0),
        "epss_date": epss.get("score_date", ""),
    }


def _load_raw() -> Dict[str, Any]:
    try:
        with ADVISORY_PATH.open("r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, json.JSONDecodeError):
        return {"snapshot": "unavailable", "advisories": []}


def _advisories() -> List[Advisory]:
    global _ADVISORIES
    if _ADVISORIES is not None:
        return _ADVISORIES
    out: List[Advisory] = []
    for row in _load_raw().get("advisories", []):
        try:
            out.append(Advisory(
                id=str(row["id"]),
                title=str(row.get("title", row["id"])),
                product=str(row.get("product", "")),
                aliases=tuple(str(x) for x in row.get("aliases", [])),
                ecosystem=str(row.get("ecosystem", "")),
                affected=str(row.get("affected", "")),
                fixed=str(row.get("fixed", "")),
                severity=str(row.get("severity", "medium")).lower(),
                cvss=float(row.get("cvss", 0) or 0),
                known_exploited=bool(row.get("known_exploited")),
                exploit_available=bool(row.get("exploit_available")),
                confidence=str(row.get("confidence", "high")),
                published=str(row.get("published", "")),
                source=str(row.get("source", "")),
                url=str(row.get("url", "")),
                limitation=str(row.get("limitation", "")),
            ))
        except (KeyError, TypeError, ValueError):
            continue
    _ADVISORIES = out
    return out


# --------------------------------------------------------------- versions ---

def _tokens(version: str) -> List[Tuple[int, Any]]:
    """Tokenise a version into comparable (kind, value) pairs.

    Handles semver, OpenSSH (8.2p1), OpenSSL letters (1.1.1f), Debian epochs
    (1:8.2p1-4ubuntu0.5) and PAN-OS hotfixes (11.0.4-h1).
    """
    value = str(version or "").strip().lower()
    if ":" in value:
        value = value.split(":", 1)[1]  # drop Debian epoch
    if value.startswith("v"):
        value = value[1:]
    out: List[Tuple[int, Any]] = []
    for tok in re.findall(r"\d+|[a-z]+", value):
        if tok.isdigit():
            out.append((0, int(tok)))
        else:
            out.append((1, tok))
    return out


def compare_versions(left: str, right: str) -> int:
    """Return -1, 0 or 1. Missing tokens compare as zero."""
    a, b = _tokens(left), _tokens(right)
    for i in range(max(len(a), len(b))):
        x = a[i] if i < len(a) else (0, 0)
        y = b[i] if i < len(b) else (0, 0)
        if x == y:
            continue
        if x[0] != y[0]:
            # A letter suffix is newer than an absent/numeric suffix.
            return 1 if x[0] > y[0] else -1
        return 1 if x[1] > y[1] else -1
    return 0


_CLAUSE = re.compile(r"^(<=|>=|<|>|==|=)?\s*([0-9a-z][0-9a-z.\-_+]*)$", re.I)


def satisfies(version: str, expression: str) -> bool:
    """Evaluate an advisory range such as '>=8.5p1 <9.8p1' or 'a || b'."""
    if not expression:
        return False
    for group in expression.split("||"):
        clauses = group.strip().split()
        if not clauses:
            continue
        ok = True
        for clause in clauses:
            m = _CLAUSE.match(clause)
            if not m:
                ok = False
                break
            op = m.group(1) or "="
            target = m.group(2)
            cmp = compare_versions(version, target)
            if op in ("=", "=="):
                ok = cmp == 0
            elif op == "<":
                ok = cmp < 0
            elif op == "<=":
                ok = cmp <= 0
            elif op == ">":
                ok = cmp > 0
            elif op == ">=":
                ok = cmp >= 0
            if not ok:
                break
        if ok:
            return True
    return False


# -------------------------------------------------------------- software ---

def normalize_software(evidence: Dict[str, Any]) -> List[Dict[str, str]]:
    """Read declared software from collector evidence.

    Accepted shapes:
      "software": [{"name": "...", "version": "...", "ecosystem": "deb"}]
      "software": {"installed": [...]}
      "software": ["openssh-server 8.2p1"]
    """
    raw = evidence.get("software") if isinstance(evidence, dict) else None
    if isinstance(raw, dict):
        raw = raw.get("installed") or []
    if not isinstance(raw, list):
        return []
    out: List[Dict[str, str]] = []
    seen = set()
    for item in raw:
        name = version = ecosystem = package = ""
        if isinstance(item, str):
            parts = item.strip().rsplit(" ", 1)
            name = parts[0].strip()
            version = parts[1].strip() if len(parts) == 2 else ""
        elif isinstance(item, dict):
            name = str(item.get("name") or "").strip()
            version = str(item.get("version") or "").strip()
            ecosystem = str(item.get("ecosystem") or "").strip().lower()
            package = str(item.get("package") or "").strip()
        if not name or not version:
            continue
        key = (name.lower(), version, ecosystem)
        if key in seen:
            continue
        seen.add(key)
        entry = {"name": name, "version": version, "ecosystem": ecosystem}
        if package:
            entry["package"] = package
        out.append(entry)
    return out


def match_evidence(asset_id: str, evidence: Dict[str, Any]) -> List[baseline_guard.Finding]:
    """Offline advisory matching. One finding per CVE per asset."""
    software = normalize_software(evidence)
    if not software:
        return []
    findings: List[baseline_guard.Finding] = []
    seen = set()
    for pkg in software:
        names = [pkg["name"]]
        if pkg.get("package"):
            names.append(pkg["package"])
        for adv in _advisories():
            if adv.id in seen:
                continue
            if not any(adv.matches_product(n) for n in names):
                continue
            if not satisfies(pkg["version"], adv.affected):
                continue
            seen.add(adv.id)
            match = VulnMatch(
                advisory=adv,
                package=pkg["name"],
                version=pkg["version"],
                confidence=adv.confidence,
                source=adv.source,
                url=adv.url,
                limitation=adv.limitation,
            )
            findings.append(match.as_finding(asset_id))
    return findings


# -------------------------------------------------------------------- OSV ---

def _load_cache() -> Dict[str, Any]:
    global _OSV_CACHE
    if _OSV_CACHE is not None:
        return _OSV_CACHE
    try:
        with CACHE_PATH.open("r", encoding="utf-8") as fh:
            _OSV_CACHE = json.load(fh)
    except (OSError, json.JSONDecodeError):
        _OSV_CACHE = {}
    return _OSV_CACHE


def _save_cache(cache: Dict[str, Any]) -> None:
    try:
        CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
        with CACHE_PATH.open("w", encoding="utf-8") as fh:
            json.dump(cache, fh)
    except OSError:
        pass


def _osv_severity(vuln: Dict[str, Any]) -> str:
    db = vuln.get("database_specific") or {}
    eco = vuln.get("ecosystem_specific") or {}
    for value in (db.get("severity"), eco.get("severity")):
        if isinstance(value, str) and value:
            v = value.lower()
            return {"moderate": "medium", "important": "high", "low": "low",
                    "medium": "medium", "high": "high", "critical": "critical",
                    "negligible": "low"}.get(v, "medium")
    return "medium"


def _osv_fixed(vuln: Dict[str, Any], package: str) -> str:
    for affected in vuln.get("affected") or []:
        pkg = (affected.get("package") or {}).get("name", "")
        if package and pkg and pkg.lower() != package.lower():
            continue
        for rng in affected.get("ranges") or []:
            for event in rng.get("events") or []:
                if event.get("fixed"):
                    return str(event["fixed"])
    return "vendor-fixed release"


def _http_json(url: str, body: Optional[dict], timeout: float) -> Any:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(
        url, data=data, method="POST" if body is not None else "GET",
        headers={"Content-Type": "application/json", "User-Agent": "CivicShield/1.1"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _fetch_osv_detail(vuln_id: str, timeout: float = 5.0) -> Optional[Dict[str, Any]]:
    try:
        return _http_json(OSV_VULN_URL + urllib.parse.quote(vuln_id, safe=""), None, timeout)
    except Exception:
        return None


def _cvss_vector_severity(vector: str) -> str:
    """Approximate CVSS v3 base severity from a vector string."""
    v = str(vector or "")
    if not v.startswith("CVSS:3"):
        return ""
    parts = {}
    for seg in v.split("/"):
        if ":" in seg:
            k, val = seg.split(":", 1)
            parts[k] = val
    try:
        av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[parts.get("AV", "N")]
        ac = {"L": 0.77, "H": 0.44}[parts.get("AC", "L")]
        scope = parts.get("S", "U")
        pr = ({"N": 0.85, "L": 0.62 if scope == "U" else 0.68, "H": 0.27 if scope == "U" else 0.5}
              .get(parts.get("PR", "N"), 0.85))
        ui = {"N": 0.85, "R": 0.62}[parts.get("UI", "N")]
        cia = {"H": 0.56, "L": 0.22, "N": 0.0}
        c = cia[parts.get("C", "N")]
        i = cia[parts.get("I", "N")]
        a = cia[parts.get("A", "N")]
        exploitability = 8.22 * av * ac * pr * ui
        iss = 1 - (1 - c) * (1 - i) * (1 - a)
        if scope == "U":
            impact = 6.42 * iss
        else:
            impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
        if impact <= 0:
            score = 0.0
        else:
            score = min(10.0, impact + exploitability)
        if score >= 9.0:
            return "critical"
        if score >= 7.0:
            return "high"
        if score >= 4.0:
            return "medium"
        return "low"
    except Exception:
        return ""


def _osv_compact(vuln: Dict[str, Any], name: str, version: str, eco: str,
                 kev_ids: Optional[set] = None) -> Dict[str, Any]:
    """Normalise one OSV vulnerability into a compact real-data advisory."""
    vuln_id = str(vuln.get("id") or "")
    cves = []
    for a in (vuln.get("aliases") or []):
        a = str(a)
        if a.startswith("CVE-") and a not in cves:
            cves.append(a)
    if vuln_id.startswith("CVE-") and vuln_id not in cves:
        cves.append(vuln_id)
    m_pref = re.match(r"^(?:UBUNTU|DEBIAN|SUSE|RH|REDHAT)-((?:CVE-\d{4}-\d+))$", vuln_id)
    if m_pref and m_pref.group(1) not in cves:
        cves.append(m_pref.group(1))
    sev_candidates = []
    fixed = ""
    matched_affs = []
    for aff in vuln.get("affected") or []:
        pkg = aff.get("package") or {}
        if str(pkg.get("name", "")).lower() != str(name or "").lower():
            continue
        aff_eco = str(pkg.get("ecosystem") or "")
        if eco and aff_eco and eco.lower() not in aff_eco.lower() and aff_eco.lower() not in eco.lower():
            continue
        matched_affs.append(aff)
    exact = [a for a in matched_affs
             if str((a.get("package") or {}).get("ecosystem", "")).lower() == (eco or "").lower()]
    use = exact or matched_affs
    for aff in use:
        for rng in aff.get("ranges") or []:
            for ev in rng.get("events") or []:
                if ev.get("fixed"):
                    fixed = str(ev["fixed"])
                    break
            if fixed:
                break
        db = aff.get("database_specific") or {}
        cmap = db.get("cves_map") or {}
        for c in cmap.get("cves") or []:
            cid = c.get("id")
            if cid and str(cid).startswith("CVE-") and str(cid) not in cves:
                cves.append(str(cid))
            for s in c.get("severity") or []:
                if str(s.get("type", "")).lower() == "ubuntu" and s.get("score"):
                    sev_candidates.append(str(s["score"]).lower())
        eco_spec = aff.get("ecosystem_specific") or {}
        if eco_spec.get("severity"):
            sev_candidates.append(str(eco_spec["severity"]).lower())
        db_spec = aff.get("database_specific") or {}
        if db_spec.get("severity"):
            sev_candidates.append(str(db_spec["severity"]).lower())
        if fixed:
            break
    for sev_entry in vuln.get("severity") or []:
        if not isinstance(sev_entry, dict):
            continue
        stype = str(sev_entry.get("type") or "").lower()
        score = str(sev_entry.get("score") or "")
        if stype == "ubuntu" and score:
            sev_candidates.append(score.lower())
        elif stype.startswith("cvss"):
            mapped = _cvss_vector_severity(score)
            if mapped:
                sev_candidates.append(mapped)
    db = vuln.get("database_specific") or {}
    eco_spec = vuln.get("ecosystem_specific") or {}
    for value in (db.get("severity"), eco_spec.get("severity")):
        if value:
            sev_candidates.append(str(value).lower())
    sev_map = {"critical": "critical", "high": "high", "important": "high",
               "moderate": "medium", "medium": "medium", "low": "low",
               "negligible": "low", "unknown": "medium"}
    severity = next((sev_map[x] for x in sev_candidates if x in sev_map), "medium")
    if not fixed:
        fixed = _osv_fixed(vuln, name)
    advisory_id = cves[0] if cves else (vuln_id or "OSV-UNKNOWN")
    aliases = list(dict.fromkeys([*cves, vuln_id]))
    title = str(vuln.get("summary") or vuln.get("details") or advisory_id).strip()
    if not title:
        title = advisory_id
    known = bool(kev_ids and any(c in kev_ids for c in cves)) if kev_ids else False
    if not known:
        for curated in _advisories():
            if advisory_id == curated.id or any(c == curated.id for c in cves):
                known = curated.known_exploited
                break
    url = (f"https://nvd.nist.gov/vuln/detail/{advisory_id}" if advisory_id.startswith("CVE-")
           else f"https://osv.dev/vulnerability/{vuln_id}")
    return {
        "id": advisory_id,
        "osv_id": vuln_id,
        "aliases": aliases,
        "title": title[:300],
        "product": name,
        "package": name,
        "version": version,
        "ecosystem": eco,
        "severity": severity,
        "cvss": 0.0,
        "fixed": fixed,
        "affected": (f"< {fixed}" if fixed and fixed != "vendor-fixed release" else "installed version affected"),
        "known_exploited": known,
        "exploit_available": known,
        "confidence": "high",
        "published": str(vuln.get("published") or ""),
        "source": "OSV.dev",
        "url": url,
        "limitation": "Live OSV.dev match for the installed package version; confirm the vendor advisory and applicable backports.",
    }


def _osv_queries_for(software: Iterable[Dict[str, str]], os_name: str = ""):
    out = []
    seen = set()
    for pkg in software:
        eco = pkg.get("osv_ecosystem") or osv_ecosystem_for(pkg, pkg.get("os_name") or os_name)
        if not eco:
            continue
        name = pkg.get("package") or pkg.get("name")
        version = pkg.get("version")
        if not name or not version:
            continue
        key = f"{eco}:{name}@{version}"
        if key in seen:
            continue
        seen.add(key)
        out.append((key, name, version, eco, {"package": {"name": name, "ecosystem": eco}, "version": version}))
    return out


def osv_query(software: Iterable[Dict[str, str]], timeout: float = 5.0,
              os_name: str = "", known_exploited_ids: Optional[set] = None,
              force: bool = False
              ) -> Tuple[List[baseline_guard.Finding], List[str]]:
    """Live OSV.dev lookup for OS and language packages (batched + detail-enriched)."""
    warnings: List[str] = []
    cache = _load_cache()
    now = time.time()
    products = _osv_queries_for(software, os_name=os_name)
    queries, meta = [], []
    for key, name, version, eco, query in products:
        cached = cache.get(key)
        if (not force and cached
                and int(cached.get("schema", 0) or 0) >= OSV_CACHE_SCHEMA
                and now - float(cached.get("ts", 0) or 0) < CACHE_TTL_SECONDS):
            continue
        queries.append(query)
        meta.append((key, name, version, eco))
    if not queries:
        return [], warnings

    detail_cache: Dict[str, Dict[str, Any]] = {}
    fetched_details = 0
    findings: List[baseline_guard.Finding] = []
    for off in range(0, len(queries), 50):
        chunk = queries[off:off + 50]
        chunk_meta = meta[off:off + 50]
        try:
            body = _http_json(OSV_BATCH_URL, {"queries": chunk}, timeout)
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            warnings.append(f"OSV.dev enrichment unavailable: {type(exc).__name__}")
            return findings, warnings
        results = body.get("results") or []
        ids_by_query: List[List[str]] = []
        missing_ids = []
        for result in results:
            ids = [str(v.get("id")) for v in (result.get("vulns") or []) if v.get("id")]
            ids_by_query.append(ids)
            for vid in ids:
                if vid not in detail_cache and fetched_details + len(missing_ids) < 1500:
                    missing_ids.append(vid)
        missing_ids = list(dict.fromkeys(missing_ids))
        if missing_ids:
            fetched_details += len(missing_ids)
            with concurrent.futures.ThreadPoolExecutor(max_workers=32) as pool:
                details = list(pool.map(lambda vid: _fetch_osv_detail(vid, timeout), missing_ids))
            for vid, detail in zip(missing_ids, details):
                detail_cache[vid] = detail or {"id": vid, "summary": vid}
        for idx, (key, name, version, eco) in enumerate(chunk_meta):
            ids = ids_by_query[idx] if idx < len(ids_by_query) else []
            compacts = []
            for vid in ids:
                detail = detail_cache.get(vid)
                if not detail:
                    detail = {"id": vid, "summary": vid}
                compacts.append(_osv_compact(detail, name, version, eco, known_exploited_ids))
            cache[key] = {"ts": now, "schema": OSV_CACHE_SCHEMA, "ecosystem": eco, "package": name,
                          "version": version, "vulns": compacts}
            for c in compacts:
                adv = _advisory_from_compact(c)
                findings.append(VulnMatch(adv, name, version, "high", "OSV.dev", adv.url,
                                          adv.limitation).as_finding(""))
    # Drop legacy cache entries from old querybatch-only schema.
    for key in list(cache.keys()):
        if str(key).startswith("__"):
            continue
        if int((cache.get(key) or {}).get("schema", 0) or 0) < OSV_CACHE_SCHEMA:
            cache.pop(key, None)
    _save_cache(cache)
    return findings, warnings


def cached_osv_advisories(software: Iterable[Dict[str, str]], os_name: str = "") -> List[Dict[str, Any]]:
    cache = _load_cache()
    out: List[Dict[str, Any]] = []
    for key, name, version, eco, _query in _osv_queries_for(software, os_name=os_name):
        entry = cache.get(key)
        if not entry or int(entry.get("schema", 0) or 0) < OSV_CACHE_SCHEMA:
            continue
        for c in entry.get("vulns") or []:
            if isinstance(c, dict) and c.get("id"):
                out.append({**c, "package": name, "version": version, "ecosystem": eco})
    return out


def osv_cache_covers(evidence: Dict[str, Any]) -> bool:
    """True when this asset has at least one package covered by the OSV cache."""
    if not isinstance(evidence, dict):
        return False
    os_name = str((evidence.get("os") or {}).get("name") or "") if isinstance(evidence.get("os"), dict) else ""
    cache = _load_cache()
    for key, _name, _version, _eco, _query in _osv_queries_for(normalize_software(evidence), os_name=os_name):
        entry = cache.get(key)
        if entry and int(entry.get("schema", 0) or 0) >= OSV_CACHE_SCHEMA:
            return True
    return False


def _advisory_from_compact(c: Dict[str, Any]) -> Advisory:
    return Advisory(
        id=str(c.get("id")), title=str(c.get("title") or c.get("id")),
        product=str(c.get("product") or c.get("package") or ""),
        aliases=tuple(str(a) for a in (c.get("aliases") or [])),
        ecosystem="osv", affected=str(c.get("affected") or ""),
        fixed=str(c.get("fixed") or "vendor-fixed release"),
        severity=str(c.get("severity") or "medium").lower(),
        cvss=float(c.get("cvss") or 0), known_exploited=bool(c.get("known_exploited")),
        exploit_available=bool(c.get("exploit_available")),
        confidence=str(c.get("confidence") or "high"), published=str(c.get("published") or ""),
        source=str(c.get("source") or "OSV.dev"), url=str(c.get("url") or ""),
        limitation=str(c.get("limitation") or "OSV.dev version match; verify vendor advisory."),
    )


def cached_osv_findings(asset_id: str, evidence: Dict[str, Any]) -> List[baseline_guard.Finding]:
    os_name = ""
    if isinstance(evidence, dict) and isinstance(evidence.get("os"), dict):
        os_name = str(evidence["os"].get("name") or "")
    software = normalize_software(evidence)
    findings = []
    seen = set()
    for c in cached_osv_advisories(software, os_name=os_name):
        rid = str(c.get("id"))
        if rid in seen:
            continue
        seen.add(rid)
        adv = _advisory_from_compact(c)
        findings.append(VulnMatch(adv, str(c.get("package") or ""), str(c.get("version") or ""),
                                  "high", "OSV.dev", adv.url, adv.limitation).as_finding(str(asset_id)))
    return findings


def windows_nvd_profile(evidence: Dict[str, Any]) -> Optional[Dict[str, str]]:
    """Map a Windows asset's OS name/build to an NVD CPE virtual match."""
    if not isinstance(evidence, dict):
        return None
    os_name = str((evidence.get("os") or {}).get("name") or "") if isinstance(evidence.get("os"), dict) else ""
    text = os_name.lower()
    if "windows" not in text:
        return None
    m = re.search(r"(10\.0\.\d+)", os_name)
    build = m.group(1) if m else ""
    base = ""
    if "2025" in text:
        base = "cpe:2.3:o:microsoft:windows_server_2025"
    elif "2022" in text:
        base = "cpe:2.3:o:microsoft:windows_server_2022"
    elif "2019" in text:
        base = "cpe:2.3:o:microsoft:windows_server_2019"
    elif "2016" in text:
        base = "cpe:2.3:o:microsoft:windows_server_2016"
    elif "windows server" in text:
        base = "cpe:2.3:o:microsoft:windows_server"
    elif "windows 11" in text:
        base = "cpe:2.3:o:microsoft:windows_11"
    elif "windows 10" in text:
        base = "cpe:2.3:o:microsoft:windows_10"
    else:
        return None
    cpe = base + (":" + build if build else "")
    return {"key": cpe, "cpe": cpe, "os_name": os_name, "base": base}


def _nvd_compact(row: Dict[str, Any], sev_label: str, kev_ids: Optional[set] = None) -> Optional[Dict[str, Any]]:
    cve = row.get("cve") if isinstance(row, dict) else None
    if not isinstance(cve, dict):
        return None
    cid = str(cve.get("id") or "")
    if not cid:
        return None
    desc = ""
    for d in cve.get("descriptions") or []:
        if str(d.get("lang", "")).lower() == "en" and d.get("value"):
            desc = str(d["value"])
            break
    metrics = cve.get("metrics") or {}
    score = 0.0
    severity = sev_label.lower()
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        rows = metrics.get(key) or []
        if rows:
            first = rows[0] if isinstance(rows[0], dict) else {}
            data = first.get("cvssData") or {}
            try:
                score = float(data.get("baseScore") or score or 0)
            except (TypeError, ValueError):
                score = score or 0
            base = data.get("baseSeverity") or first.get("baseSeverity")
            if base:
                severity = str(base).lower()
            break
    known = bool(kev_ids and cid in kev_ids)
    if not known:
        for curated in _advisories():
            if curated.id == cid:
                known = curated.known_exploited
                break
    return {
        "id": cid,
        "title": (desc or cid)[:300],
        "product": "Windows",
        "package": "windows",
        "version": "",
        "ecosystem": "nvd",
        "severity": severity,
        "cvss": round(score, 1),
        "fixed": "Apply the latest Windows security updates",
        "affected": "Windows OS build",
        "known_exploited": known,
        "exploit_available": known,
        "confidence": "medium",
        "published": str(cve.get("published") or "")[:10],
        "source": "NVD",
        "url": f"https://nvd.nist.gov/vuln/detail/{cid}",
        "limitation": "NVD CPE match for this Windows OS build; confirm installed cumulative updates and patch level.",
    }


def nvd_sync_windows(evidence: Dict[str, Any], kev_ids: Optional[set] = None,
                     timeout: float = 45.0, force: bool = False
                     ) -> Tuple[List[baseline_guard.Finding], List[str], int]:
    """Fetch real critical/high NVD CVEs for a Windows OS build and cache them."""
    profile = windows_nvd_profile(evidence)
    if not profile:
        return [], [], 0
    cache = _load_nvd_cache()
    now = time.time()
    entry = cache.get(profile["key"])
    if (not force and entry
            and now - float(entry.get("ts", 0) or 0) < NVD_CACHE_TTL_SECONDS):
        advisories = entry.get("advisories") or []
        return ([], [], len(advisories))
    advisories: List[Dict[str, Any]] = []
    warnings: List[str] = []
    seen = set()
    for sev in ("CRITICAL", "HIGH"):
        params = {
            "virtualMatchString": profile["cpe"],
            "cvssV3Severity": sev,
            "resultsPerPage": "500",
        }
        url = NVD_API_URL + "?" + urllib.parse.urlencode(params)
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "CivicShield/1.1"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                body = json.loads(resp.read().decode("utf-8"))
        except Exception as exc:  # noqa: BLE001
            warnings.append(f"NVD API unavailable: {type(exc).__name__}")
            continue
        for row in body.get("vulnerabilities") or []:
            compact = _nvd_compact(row, sev, kev_ids)
            if compact and compact["id"] not in seen:
                seen.add(compact["id"])
                advisories.append(compact)
    if advisories:
        cache[profile["key"]] = {"ts": now, "os_name": profile["os_name"], "advisories": advisories}
        _save_nvd_cache(cache)
    return [], warnings, len(advisories)


def nvd_cached_advisories(evidence: Dict[str, Any]) -> List[Dict[str, Any]]:
    profile = windows_nvd_profile(evidence)
    if not profile:
        return []
    entry = _load_nvd_cache().get(profile["key"])
    if not entry:
        return []
    return list(entry.get("advisories") or [])


def nvd_cached_findings(asset_id: str, evidence: Dict[str, Any]) -> List[baseline_guard.Finding]:
    out = []
    seen = set()
    for c in nvd_cached_advisories(evidence):
        cid = str(c.get("id") or "")
        if not cid or cid in seen:
            continue
        seen.add(cid)
        adv = Advisory(
            id=cid, title=str(c.get("title") or cid), product="Windows",
            aliases=(), ecosystem="nvd", affected=str(c.get("affected") or "Windows OS build"),
            fixed=str(c.get("fixed") or "Apply the latest Windows security updates"),
            severity=str(c.get("severity") or "medium").lower(),
            cvss=float(c.get("cvss") or 0),
            known_exploited=bool(c.get("known_exploited")),
            exploit_available=bool(c.get("exploit_available")),
            confidence=str(c.get("confidence") or "medium"),
            published=str(c.get("published") or ""),
            source=str(c.get("source") or "NVD"), url=str(c.get("url") or ""),
            limitation=str(c.get("limitation") or ""),
        )
        out.append(VulnMatch(adv, str(c.get("os_name") or "Windows"), "", "medium",
                             "NVD", adv.url, adv.limitation).as_finding(str(asset_id)))
    return out


def scan(asset_id: str, evidence: Dict[str, Any], online: bool = False) -> Tuple[List[baseline_guard.Finding], List[str]]:
    """Offline-first scan with cached + optional live OSV.dev enrichment."""
    findings = [] if osv_cache_covers(evidence) else match_evidence(asset_id, evidence)
    known = {f.rule_id for f in findings}
    for f in cached_osv_findings(asset_id, evidence):
        if f.rule_id not in known:
            findings.append(f)
            known.add(f.rule_id)
    for f in nvd_cached_findings(asset_id, evidence):
        if f.rule_id not in known:
            findings.append(f)
            known.add(f.rule_id)
    warnings: List[str] = []
    if online:
        os_name = ""
        if isinstance(evidence, dict) and isinstance(evidence.get("os"), dict):
            os_name = str(evidence["os"].get("name") or "")
        live, warnings = osv_query(normalize_software(evidence), os_name=os_name)
        for f in live:
            f.asset_id = str(asset_id)
            if f.rule_id not in known:
                findings.append(f)
                known.add(f.rule_id)
    return findings, warnings


def advisory_for(cve: str) -> Optional[Advisory]:
    for adv in _advisories():
        if adv.id.lower() == (cve or "").lower():
            return adv
    return None
