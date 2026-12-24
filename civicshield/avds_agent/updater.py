"""Signed self-update manager with staged install, health check and rollback.

The agent never accepts unsigned or tampered releases: every manifest must
verify against the pinned control-plane Ed25519 public key, the artifact hash
and size must match, and platform/architecture/version compatibility is
checked before staging. Activation health failures automatically restore the
previous slot.
"""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, Callable, Dict, Optional

from . import crypto
from .spec import (
    arch_family, compare_versions, normalize_os, valid_version, version_tuple,
)
from .store import LocalStore

STATE_FILE = "versions/state.json"


class UpdateResult(dict):
    pass


class UpdateManager:
    def __init__(self, store: LocalStore):
        self.store = store
        self.state = self.store.read_json(STATE_FILE) or {
            "current": None, "previous": None, "slots": {}, "history": [],
        }
        self._save_state()

    def _save_state(self) -> None:
        self.store.write_json(STATE_FILE, self.state)

    def ensure_initial(self, version: str) -> None:
        if not self.state.get("current"):
            self.state.update({
                "current": version, "previous": None,
                "slots": {version: {"kind": "builtin", "installed_at": time.time()}},
                "history": [],
            })
            self._save_state()
            self.store.write_json(f"versions/{version}/slot.json",
                                  {"version": version, "kind": "builtin"})
            return
        current = str(self.state.get("current") or "")
        try:
            newer = compare_versions(version, current) > 0
        except ValueError:
            newer = False
        slot = (self.state.get("slots") or {}).get(current) or {}
        # In-place source deployments (installer refresh) bump the code version;
        # reflect that in the local version state when the active slot is builtin.
        if newer and slot.get("kind", "builtin") == "builtin":
            self.state["previous"] = current
            self.state["current"] = version
            self.state.setdefault("slots", {})[version] = {
                "kind": "builtin", "installed_at": time.time()}
            self._save_state()
            self.store.write_json(f"versions/{version}/slot.json",
                                  {"version": version, "kind": "builtin"})

    @property
    def current_version(self) -> str:
        return str(self.state.get("current") or "0.0.0")

    @property
    def previous_version(self) -> Optional[str]:
        prev = self.state.get("previous")
        return str(prev) if prev else None

    def _slot_manifest_path(self, version: str) -> str:
        return f"versions/{version}/manifest.json"

    def _slot_artifact_path(self, version: str) -> str:
        return f"versions/{version}/artifact.bin"

    def stage_and_activate(
        self,
        manifest: Dict[str, Any],
        signature: str,
        artifact: bytes,
        public_key_b64: str,
        os_name: str,
        arch: str,
        health_check: Optional[Callable[[str], bool]] = None,
        expected_release_id: Optional[str] = None,
    ) -> UpdateResult:
        """Verify, stage, activate; auto-rollback on failed activation."""
        now = time.time()
        base = {"to_version": manifest.get("version"), "from_version": self.current_version,
                "staged": False, "activated": False, "rolled_back": False, "ts": now}
        try:
            m = dict(manifest or {})
            if not signature or not crypto.verify_payload(public_key_b64, m, signature):
                return self._fail(base, "invalid_manifest_signature", family="signature")
            if m.get("schema") != "avds.release.v1":
                return self._fail(base, "unsupported_manifest_schema")
            version = str(m.get("version") or "")
            if not valid_version(version):
                return self._fail(base, "invalid_release_version")
            base["to_version"] = version
            if expected_release_id and m.get("release_id") != expected_release_id:
                return self._fail(base, "release_id_mismatch")
            if normalize_os(m.get("os")) != normalize_os(os_name):
                return self._fail(base, "incompatible_os")
            if arch_family(m.get("arch")) != arch_family(arch):
                return self._fail(base, "incompatible_arch")
            # downgrade / same-version protection
            try:
                if compare_versions(version, self.current_version) <= 0:
                    return self._fail(base, "downgrade_or_same_version_rejected")
            except ValueError:
                return self._fail(base, "invalid_version_comparison")
            # version compatibility window (current -> target)
            compat_from = m.get("compatible_from")
            compat_to = m.get("compatible_to")
            try:
                if compat_from and compare_versions(self.current_version, str(compat_from)) < 0:
                    return self._fail(base, "incompatible_agent_version_too_old")
                if compat_to and compare_versions(self.current_version, str(compat_to)) > 0:
                    return self._fail(base, "incompatible_agent_version_too_new")
            except ValueError:
                return self._fail(base, "invalid_compatibility_window")
            expected_hash = str(m.get("sha256") or "").lower()
            if not expected_hash or len(expected_hash) != 64:
                return self._fail(base, "missing_artifact_hash")
            if crypto.sha256_hex(artifact or b"") != expected_hash:
                return self._fail(base, "artifact_integrity_failed")
            if m.get("size") is not None and int(m["size"]) != len(artifact or b""):
                return self._fail(base, "artifact_size_mismatch")

            staging_dir = f"versions/.staging-{version}"
            self.store.remove(staging_dir)
            self.store.write_bytes(f"{staging_dir}/artifact.bin", artifact)
            self.store.write_json(f"{staging_dir}/manifest.json", m)
            self.store.write_json(f"{staging_dir}/signature.json", {"signature": signature})
            base["staged"] = True
            base["previous_version"] = self.current_version

            slot_dir = f"versions/{version}"
            self.store.remove(slot_dir)
            # copy staged files into final slot (read back from store for atomicity)
            art = self.store.read_bytes(f"{staging_dir}/artifact.bin") or b""
            self.store.write_bytes(f"{slot_dir}/artifact.bin", art)
            self.store.write_json(f"{slot_dir}/manifest.json", m)
            self.store.write_json(f"{slot_dir}/signature.json", {"signature": signature})
            self.store.remove(staging_dir)

            previous = self.current_version
            old_previous = self.state.get("previous")
            self.state["previous"] = previous
            self.state["current"] = version
            self.state.setdefault("slots", {})[version] = {
                "kind": "release", "release_id": m.get("release_id"),
                "installed_at": now, "sha256": expected_hash,
            }
            self._save_state()

            healthy = True
            try:
                healthy = bool(health_check(version)) if health_check else True
            except Exception:  # noqa: BLE001 - treat crashed health check as failure
                healthy = False
            if not healthy:
                # automatic rollback to the previous slot
                self.store.remove(slot_dir)
                self.state["current"] = previous
                self.state["previous"] = old_previous
                self.state.get("slots", {}).pop(version, None)
                self._append_history({
                    "ts": time.time(), "action": "upgrade", "from": previous,
                    "to": version, "status": "rolled_back",
                    "error": "activation_health_check_failed",
                })
                self._save_state()
                return UpdateResult({
                    **base, "status": "rolled_back", "rolled_back": True,
                    "activated": False, "current_version": self.current_version,
                    "error": "activation_health_check_failed",
                })

            self._append_history({
                "ts": time.time(), "action": "upgrade", "from": previous,
                "to": version, "status": "activated", "error": "",
            })
            self._save_state()
            return UpdateResult({
                **base, "status": "activated", "activated": True, "rolled_back": False,
                "current_version": version, "error": None,
            })
        except Exception as exc:  # noqa: BLE001
            return self._fail(base, f"update_error:{type(exc).__name__}")

    def _fail(self, base: Dict[str, Any], error: str, family: str = "validation") -> UpdateResult:
        self._append_history({
            "ts": time.time(), "action": "upgrade", "from": self.current_version,
            "to": base.get("to_version"), "status": "failed", "error": error,
        })
        self._save_state()
        return UpdateResult({
            **base, "status": "failed", "error": error, "error_family": family,
            "activated": False, "rolled_back": False, "current_version": self.current_version,
        })

    def _append_history(self, entry: Dict[str, Any]) -> None:
        hist = self.state.setdefault("history", [])
        hist.append(entry)
        del hist[:-100]

    def rollback(self, target_version: Optional[str] = None,
                 health_check: Optional[Callable[[str], bool]] = None) -> UpdateResult:
        now = time.time()
        current = self.current_version
        target = target_version or self.previous_version
        base = {"from_version": current, "to_version": target, "ts": now}
        if not target:
            return UpdateResult({**base, "status": "failed", "error": "no_previous_version",
                                 "current_version": current})
        if target == current:
            return UpdateResult({**base, "status": "failed", "error": "already_current",
                                 "current_version": current})
        slot = self.state.get("slots", {}).get(target)
        if not slot:
            return UpdateResult({**base, "status": "failed", "error": "target_version_not_installed",
                                 "current_version": current})
        if slot.get("kind") == "release":
            # verify stored slot integrity before activating it
            try:
                m = self.store.read_json(self._slot_manifest_path(target), {}) or {}
                sig = (self.store.read_json(f"versions/{target}/signature.json", {}) or {}).get("signature", "")
                art = self.store.read_bytes(self._slot_artifact_path(target)) or b""
                if crypto.sha256_hex(art) != str(m.get("sha256", "")).lower():
                    return UpdateResult({**base, "status": "failed", "error": "slot_integrity_failed",
                                         "current_version": current})
            except Exception:  # noqa: BLE001
                return UpdateResult({**base, "status": "failed", "error": "slot_verification_error",
                                     "current_version": current})
        old_previous = self.state.get("previous")
        self.state["previous"] = current
        self.state["current"] = target
        self._save_state()
        healthy = True
        try:
            healthy = bool(health_check(target)) if health_check else True
        except Exception:  # noqa: BLE001
            healthy = False
        if not healthy:
            self.state["current"] = current
            self.state["previous"] = old_previous
            self._save_state()
            self._append_history({"ts": time.time(), "action": "rollback", "from": current,
                                  "to": target, "status": "failed",
                                  "error": "rollback_health_check_failed"})
            self._save_state()
            return UpdateResult({**base, "status": "failed", "error": "rollback_health_check_failed",
                                 "current_version": current})
        self._append_history({"ts": time.time(), "action": "rollback", "from": current,
                              "to": target, "status": "rolled_back", "error": ""})
        self._save_state()
        return UpdateResult({**base, "status": "rolled_back", "rolled_back": True,
                             "current_version": target})

    def history(self) -> list:
        return list(self.state.get("history", []))
