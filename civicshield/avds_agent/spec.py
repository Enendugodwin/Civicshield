"""Shared AVDS agent protocol specification (stdlib only).

Imported by both the control plane (CivicShield backend) and the standalone
endpoint agent. It defines the typed job contract, the modular capability
registry, approved configuration keys and version helpers. No I/O here.
"""
from __future__ import annotations

import re
from typing import Any, Dict, Iterable, Optional, Tuple

AGENT_VERSION = "1.0.0"
MIN_SUPPORTED_VERSION_DEFAULT = "1.0.0"

# ---------------------------------------------------------------------------
# Jobs: allowlisted typed operations. SHELL_COMMAND backs the admin-approved Live Terminal.
# ---------------------------------------------------------------------------
JOB_TYPES: Tuple[str, ...] = (
    "INVENTORY_REFRESH",
    "EVIDENCE_COLLECTION",
    "VULNERABILITY_ASSESSMENT",
    "POLICY_SYNC",
    "POLICY_VALIDATE",
    "POLICY_APPLY",
    "POLICY_VERIFY",
    "HEALTH_CHECK",
    "CONFIGURATION_UPDATE",
    "AGENT_UPGRADE",
    "AGENT_RESTART",
    "POLICY_ROLLBACK",
    "AGENT_ROLLBACK",
    "AGENT_UNINSTALL",
    "SHELL_COMMAND",
)

# Jobs that change host state, policy enforcement or agent lifecycle require
# an explicit administrator approval before the agent will accept them.
SENSITIVE_JOB_TYPES = frozenset({
    "POLICY_APPLY",
    "POLICY_ROLLBACK",
    "CONFIGURATION_UPDATE",
    "AGENT_UPGRADE",
    "AGENT_ROLLBACK",
    "AGENT_RESTART",
    "AGENT_UNINSTALL",
    "SHELL_COMMAND",
})

# ---------------------------------------------------------------------------
# Capability / module registry. Executable capabilities only arrive through
# signed releases; administrators can only enable/disable these known modules.
# ---------------------------------------------------------------------------
_ANY_ARCH = ["x86_64", "amd64", "arm64", "aarch64"]

MODULE_REGISTRY: Dict[str, Dict[str, Any]] = {
    "core.inventory": {
        "module_id": "core.inventory",
        "name": "Core Inventory",
        "version": "1.0.0",
        "description": "Read-only host and software inventory plus health reporting.",
        "supported_os": ["linux", "windows"],
        "supported_arch": _ANY_ARCH,
        "required_permissions": ["read-only"],
        "dependencies": [],
        "operations": ["INVENTORY_REFRESH", "HEALTH_CHECK"],
        "compatibility": {"min_agent_version": "1.0.0"},
        "can_enforce": False,
        "requires_approval": False,
        "default_enabled": True,
    },
    "civicshield.assist": {
        "module_id": "civicshield.assist",
        "name": "CivicShield Resilience Assistance",
        "version": "1.0.0",
        "description": "Read-only host evidence collection that feeds CivicShield assets, detection, risk scoring and recovery readiness. AVDS is an add-on to CivicShield's wider resilience workflow.",
        "supported_os": ["linux", "windows"],
        "supported_arch": _ANY_ARCH,
        "required_permissions": ["read-only"],
        "dependencies": ["core.inventory"],
        "operations": ["EVIDENCE_COLLECTION"],
        "compatibility": {"min_agent_version": "1.0.0"},
        "can_enforce": False,
        "requires_approval": False,
        "default_enabled": True,
    },
    "scan.vulnerability": {
        "module_id": "scan.vulnerability",
        "name": "Vulnerability Telemetry",
        "version": "1.0.0",
        "description": "Deterministic software version telemetry for vulnerability review (no network scanning).",
        "supported_os": ["linux", "windows"],
        "supported_arch": _ANY_ARCH,
        "required_permissions": ["read-only"],
        "dependencies": ["core.inventory"],
        "operations": ["VULNERABILITY_ASSESSMENT"],
        "compatibility": {"min_agent_version": "1.0.0"},
        "can_enforce": False,
        "requires_approval": False,
        "default_enabled": True,
    },
    "policy.agent": {
        "module_id": "policy.agent",
        "name": "Policy & Configuration",
        "version": "1.0.0",
        "description": "Signed policy synchronization, local validation, configuration update and rollback.",
        "supported_os": ["linux", "windows"],
        "supported_arch": _ANY_ARCH,
        "required_permissions": ["read-only"],
        "dependencies": [],
        "operations": [
            "POLICY_SYNC", "POLICY_VALIDATE", "POLICY_VERIFY",
            "POLICY_ROLLBACK", "CONFIGURATION_UPDATE",
        ],
        "compatibility": {"min_agent_version": "1.0.0"},
        "can_enforce": False,
        "requires_approval": True,
        "default_enabled": True,
    },
    "enforce.host": {
        "module_id": "enforce.host",
        "name": "Controlled Host Enforcement",
        "version": "1.0.0",
        "description": "Narrowly scoped privileged helper for approved, allowlisted policy enforcement actions.",
        "supported_os": ["linux", "windows"],
        "supported_arch": _ANY_ARCH,
        "required_permissions": ["root", "administrator"],
        "dependencies": ["policy.agent"],
        "operations": ["POLICY_APPLY"],
        "compatibility": {"min_agent_version": "1.0.0"},
        "can_enforce": True,
        "requires_approval": True,
        "default_enabled": False,
    },
    "terminal.remote": {
        "module_id": "terminal.remote",
        "name": "Live Terminal",
        "version": "1.0.0",
        "description": "Admin-approved command execution for the CivicShield Live Terminal. Runs as the agent service account; every command is audited.",
        "supported_os": ["linux", "windows"],
        "supported_arch": _ANY_ARCH,
        "required_permissions": ["host-shell"],
        "dependencies": [],
        "operations": ["SHELL_COMMAND"],
        "compatibility": {"min_agent_version": "1.0.0"},
        "can_enforce": True,
        "requires_approval": True,
        "default_enabled": True,
    },
    "update.self": {
        "module_id": "update.self",
        "name": "Signed Self-Update Manager",
        "version": "1.0.0",
        "description": "Verified staged updates, activation confirmation, restart, rollback and controlled uninstall.",
        "supported_os": ["linux", "windows"],
        "supported_arch": _ANY_ARCH,
        "required_permissions": ["service-control"],
        "dependencies": [],
        "operations": ["AGENT_UPGRADE", "AGENT_ROLLBACK", "AGENT_RESTART", "AGENT_UNINSTALL"],
        "compatibility": {"min_agent_version": "1.0.0"},
        "can_enforce": True,
        "requires_approval": True,
        "default_enabled": True,
    },
}

# Allowlisted enforcement actions a policy may request. The privileged helper
# implements only these units; values are boolean flags recorded by the helper.
ENFORCEMENT_ACTIONS = (
    "host.require_mfa",
    "host.disable_insecure_service",
    "host.restrict_remote_admin",
)

JOB_ALLOWED_KEYS: Dict[str, set] = {
    "INVENTORY_REFRESH": set(),
    "EVIDENCE_COLLECTION": {"quick", "exposure"},
    "VULNERABILITY_ASSESSMENT": {"scope"},
    "POLICY_SYNC": {"force"},
    "POLICY_VALIDATE": set(),
    "POLICY_APPLY": {"policy_version"},
    "POLICY_VERIFY": set(),
    "HEALTH_CHECK": set(),
    "CONFIGURATION_UPDATE": set(),
    "AGENT_UPGRADE": {"release_id", "target_version"},
    "AGENT_ROLLBACK": {"target_version"},
    "AGENT_RESTART": {"delay_seconds"},
    "POLICY_ROLLBACK": set(),
    "AGENT_UNINSTALL": {"confirm"},
    "SHELL_COMMAND": {"command", "timeout_seconds"},
}

# Approved agent configuration keys and their constraints. Unknown keys are
# rejected so configuration can never become a code/command channel.
CONFIG_KEYS: Dict[str, Dict[str, Any]] = {
    "heartbeat_interval_seconds": {"type": "int", "min": 5, "max": 3600, "default": 30},
    "poll_interval_seconds": {"type": "int", "min": 3, "max": 600, "default": 3},
    "log_level": {"type": "enum", "values": ["debug", "info", "warning", "error"], "default": "info"},
    "telemetry_upload": {"type": "bool", "default": True},
    "enforcement_actions": {"type": "action_list", "default": []},
}

DEFAULT_CONFIG: Dict[str, Any] = {k: v["default"] for k, v in CONFIG_KEYS.items()}

_VERSION_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:[-+][A-Za-z0-9.-]+)?$")


def version_tuple(v: str) -> Tuple[int, int, int]:
    m = _VERSION_RE.match(str(v or "").strip())
    if not m:
        raise ValueError(f"invalid version: {v!r}")
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def compare_versions(a: str, b: str) -> int:
    ta, tb = version_tuple(a), version_tuple(b)
    return (ta > tb) - (ta < tb)


def valid_version(v: Any) -> bool:
    try:
        version_tuple(str(v))
        return True
    except ValueError:
        return False


def arch_family(arch: str) -> str:
    a = str(arch or "").strip().lower()
    if a in ("x86_64", "amd64", "x64", "x86-64"):
        return "x86_64"
    if a in ("aarch64", "arm64", "armv8", "armv8l"):
        return "arm64"
    return a


def normalize_os(os_name: str) -> str:
    o = str(os_name or "").strip().lower()
    if o.startswith("win"):
        return "windows"
    if o in ("linux", "ubuntu", "debian", "rhel", "oracle", "centos", "fedora", "alpine"):
        return "linux"
    return o


def normalize_arch(arch: str) -> str:
    a = arch_family(arch)
    return {"x86_64": "x86_64", "arm64": "arm64"}.get(a, a or "x86_64")


def module_supports(module: Dict[str, Any], os_name: str, arch: str,
                    agent_version: str = AGENT_VERSION) -> bool:
    os_n = normalize_os(os_name)
    arch_n = arch_family(arch)
    if os_n not in module.get("supported_os", []):
        return False
    supported_arch = [arch_family(x) for x in module.get("supported_arch", [])]
    if supported_arch and arch_n not in supported_arch:
        return False
    try:
        min_v = module.get("compatibility", {}).get("min_agent_version", "1.0.0")
        return compare_versions(agent_version, min_v) >= 0
    except ValueError:
        return False


def default_modules_for(os_name: str, arch: str, agent_version: str = AGENT_VERSION) -> Dict[str, bool]:
    """Read-only modules start enabled; enforcement/update default off until approved."""
    out = {}
    for mid, mod in MODULE_REGISTRY.items():
        supported = module_supports(mod, os_name, arch, agent_version)
        out[mid] = bool(supported and mod.get("default_enabled", not mod.get("can_enforce") and not mod.get("requires_approval")))
    return out


def job_module(job_type: str) -> Optional[str]:
    for mid, mod in MODULE_REGISTRY.items():
        if job_type in mod.get("operations", []):
            return mid
    return None


def module_for_operation(job_type: str) -> Optional[str]:
    return job_module(job_type)


def registry_public() -> Dict[str, Dict[str, Any]]:
    return {k: dict(v) for k, v in MODULE_REGISTRY.items()}


def _as_int(v: Any, name: str, lo: int, hi: int) -> int:
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        try:
            v = int(v)
        except (TypeError, ValueError):
            raise ValueError(f"{name} must be an integer")
    if isinstance(v, bool) or v < lo or v > hi:
        raise ValueError(f"{name} must be between {lo} and {hi}")
    return int(v)


def validate_job_params(job_type: str, params: Any) -> Dict[str, Any]:
    """Strict typed params validation. Rejects unknown job types and keys."""
    if job_type not in JOB_TYPES:
        raise ValueError(f"unsupported job type: {job_type!r}")
    if params is None:
        params = {}
    if not isinstance(params, dict):
        raise ValueError("params must be an object")
    allowed = JOB_ALLOWED_KEYS.get(job_type, set())
    unknown = set(params) - allowed
    if unknown:
        raise ValueError(f"params not allowed for {job_type}: {sorted(unknown)}")
    out: Dict[str, Any] = {}

    if job_type == "AGENT_UPGRADE":
        rid = params.get("release_id")
        if not isinstance(rid, str) or not rid.strip() or len(rid) > 80:
            raise ValueError("AGENT_UPGRADE requires release_id")
        out["release_id"] = rid.strip()
        if "target_version" in params:
            tv = params["target_version"]
            if not valid_version(tv):
                raise ValueError("target_version must be semver")
            out["target_version"] = str(tv)
    elif job_type == "AGENT_ROLLBACK":
        if "target_version" in params and params["target_version"] is not None:
            if not valid_version(params["target_version"]):
                raise ValueError("target_version must be semver")
            out["target_version"] = str(params["target_version"])
    elif job_type == "AGENT_RESTART":
        if "delay_seconds" in params:
            out["delay_seconds"] = _as_int(params["delay_seconds"], "delay_seconds", 0, 60)
    elif job_type == "POLICY_APPLY":
        if "policy_version" in params and params["policy_version"] is not None:
            out["policy_version"] = _as_int(params["policy_version"], "policy_version", 1, 10**9)
    elif job_type == "VULNERABILITY_ASSESSMENT":
        if "scope" in params and params["scope"] not in (None, "packages", "full"):
            raise ValueError("scope must be 'packages' or 'full'")
        if params.get("scope"):
            out["scope"] = params["scope"]
    elif job_type == "EVIDENCE_COLLECTION":
        if "quick" in params:
            if not isinstance(params["quick"], bool):
                raise ValueError("quick must be a boolean")
            out["quick"] = params["quick"]
        if "exposure" in params and params["exposure"] is not None:
            if params["exposure"] not in ("lan", "edge", "wan", "internet"):
                raise ValueError("exposure must be lan, edge, wan or internet")
            out["exposure"] = params["exposure"]
    elif job_type == "POLICY_SYNC":
        if "force" in params and not isinstance(params["force"], bool):
            raise ValueError("force must be a boolean")
        if "force" in params:
            out["force"] = params["force"]
    elif job_type == "AGENT_UNINSTALL":
        if params.get("confirm") is not True:
            raise ValueError("AGENT_UNINSTALL requires confirm=true")
        out["confirm"] = True
    elif job_type == "SHELL_COMMAND":
        command = params.get("command")
        if not isinstance(command, str) or not command.strip() or len(command) > 4000 or "\x00" in command:
            raise ValueError("command must be 1..4000 characters")
        out["command"] = command
        if "timeout_seconds" in params and params["timeout_seconds"] is not None:
            out["timeout_seconds"] = _as_int(params["timeout_seconds"], "timeout_seconds", 1, 60)
    return out


def validate_config(config: Any) -> Dict[str, Any]:
    """Validate an approved configuration patch; returns only known keys."""
    if config is None:
        return {}
    if not isinstance(config, dict):
        raise ValueError("config must be an object")
    unknown = set(config) - set(CONFIG_KEYS)
    if unknown:
        raise ValueError(f"unknown config keys: {sorted(unknown)}")
    out: Dict[str, Any] = {}
    for k, v in config.items():
        spec = CONFIG_KEYS[k]
        t = spec["type"]
        if t == "int":
            out[k] = _as_int(v, k, spec["min"], spec["max"])
        elif t == "bool":
            if not isinstance(v, bool):
                raise ValueError(f"{k} must be a boolean")
            out[k] = v
        elif t == "enum":
            if v not in spec["values"]:
                raise ValueError(f"{k} must be one of {spec['values']}")
            out[k] = v
        elif t == "action_list":
            if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
                raise ValueError(f"{k} must be a list of strings")
            bad = [x for x in v if x not in ENFORCEMENT_ACTIONS]
            if bad:
                raise ValueError(f"unsupported enforcement actions: {bad}")
            out[k] = sorted(set(v))
    return out


def effective_config(config: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    merged = dict(DEFAULT_CONFIG)
    if isinstance(config, dict):
        for k in CONFIG_KEYS:
            if k in config:
                merged[k] = config[k]
    return merged
