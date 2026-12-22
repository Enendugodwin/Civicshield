"""Database models for centrally managed AVDS endpoint agents."""
from __future__ import annotations

import time

from sqlalchemy import Column, Float, Integer, String, Text, UniqueConstraint

from app.database import Base


def _ts() -> float:
    return time.time()


class AVDSAgent(Base):
    __tablename__ = "avds_agents"
    id = Column(String, primary_key=True)  # agt_<hex>
    name = Column(String, default="")
    hostname = Column(String, default="")
    os = Column(String, default="")  # linux | windows
    arch = Column(String, default="")
    agent_version = Column(String, default="1.0.0")
    group_name = Column(String, default="default")
    public_key = Column(Text, default="")  # per-agent Ed25519 public key (b64)
    status = Column(String, default="online")  # online | offline | revoked | uninstalled
    revoked = Column(Integer, default=0)
    revoked_at = Column(Float, default=0.0)
    last_heartbeat = Column(Float, default=0.0)
    last_contact_status = Column(String, default="")
    capabilities_json = Column(Text, default="{}")   # reported module support
    enabled_modules_json = Column(Text, default="{}")  # approved enable/disable map
    config_json = Column(Text, default="{}")         # approved agent configuration
    desired_config_version = Column(Integer, default=1)
    desired_policy_version = Column(Integer, default=0)
    reported_policy_version = Column(Integer, default=0)
    applied_policy_version = Column(Integer, default=0)
    reported_config_version = Column(Integer, default=0)
    inventory_json = Column(Text, default="{}")
    update_status = Column(String, default="")  # activated | failed | rolled_back | ""
    last_update_error = Column(Text, default="")
    uninstall_requested = Column(Integer, default=0)
    enrolled_at = Column(Float, default=_ts)
    updated_at = Column(Float, default=_ts)


class AVDSEnrollmentToken(Base):
    __tablename__ = "avds_enrollment_tokens"
    id = Column(Integer, primary_key=True)
    token_hash = Column(String, unique=True, nullable=False)
    label = Column(String, default="")
    group_name = Column(String, default="default")
    created_by = Column(String, default="")
    created_at = Column(Float, default=_ts)
    expires_at = Column(Float, default=0.0)
    max_uses = Column(Integer, default=1)
    uses = Column(Integer, default=0)
    revoked = Column(Integer, default=0)
    note = Column(Text, default="")


class AVDSPolicyBundle(Base):
    __tablename__ = "avds_policy_bundles"
    id = Column(Integer, primary_key=True)
    agent_id = Column(String, index=True, default="")
    version = Column(Integer, default=1)
    bundle_id = Column(String, default="")
    policy_json = Column(Text, default="{}")
    signature = Column(Text, default="")
    signed_at = Column(Float, default=_ts)
    expires_at = Column(Float, default=0.0)
    created_by = Column(String, default="")
    active = Column(Integer, default=1)


class AVDSJob(Base):
    __tablename__ = "avds_jobs"
    __table_args__ = (UniqueConstraint("agent_id", "idempotency_key", name="uq_avds_job_idem"),)
    id = Column(String, primary_key=True)  # job_<uuid>
    agent_id = Column(String, index=True, default="")
    job_type = Column(String, default="")
    params_json = Column(Text, default="{}")
    status = Column(String, default="queued")
    # pending_approval | queued | dispatched | succeeded | failed | rejected | cancelled
    requires_approval = Column(Integer, default=0)
    approved_by = Column(String, default="")
    requested_by = Column(String, default="")
    idempotency_key = Column(String, nullable=True, default=None)  # NULL allowed repeatedly
    rollout_id = Column(String, default="")
    result_json = Column(Text, default="{}")
    error = Column(Text, default="")
    attempts = Column(Integer, default=0)
    max_attempts = Column(Integer, default=3)
    lease_expires_at = Column(Float, default=0.0)
    created_at = Column(Float, default=_ts)
    updated_at = Column(Float, default=_ts)
    dispatched_at = Column(Float, default=0.0)
    completed_at = Column(Float, default=0.0)


class AVDSRelease(Base):
    __tablename__ = "avds_releases"
    id = Column(String, primary_key=True)  # rel_<uuid>
    version = Column(String, default="")
    os = Column(String, default="")
    arch = Column(String, default="")
    notes = Column(Text, default="")
    artifact_b64 = Column(Text, default="")
    sha256 = Column(String, default="")
    size = Column(Integer, default=0)
    manifest_json = Column(Text, default="{}")
    signature = Column(Text, default="")
    compatible_from = Column(String, default="")
    compatible_to = Column(String, default="")
    created_by = Column(String, default="")
    created_at = Column(Float, default=_ts)


class AVDSRollout(Base):
    __tablename__ = "avds_rollouts"
    id = Column(String, primary_key=True)  # rol_<uuid>
    name = Column(String, default="")
    release_id = Column(String, index=True, default="")
    mode = Column(String, default="single")  # single|selected|group|canary|full
    status = Column(String, default="active")  # active|paused|cancelled|completed
    targets_json = Column(Text, default="[]")
    selector_json = Column(Text, default="{}")
    created_by = Column(String, default="")
    created_at = Column(Float, default=_ts)
    updated_at = Column(Float, default=_ts)


class AVDSUpdateHistory(Base):
    __tablename__ = "avds_update_history"
    id = Column(Integer, primary_key=True)
    job_id = Column(String, index=True, default="")
    agent_id = Column(String, index=True, default="")
    release_id = Column(String, default="")
    rollout_id = Column(String, default="")
    from_version = Column(String, default="")
    to_version = Column(String, default="")
    status = Column(String, default="queued")  # queued|dispatched|activated|failed|rolled_back|cancelled
    error = Column(Text, default="")
    detail_json = Column(Text, default="{}")
    created_at = Column(Float, default=_ts)
    updated_at = Column(Float, default=_ts)


class AVDSTelemetry(Base):
    __tablename__ = "avds_telemetry"
    id = Column(Integer, primary_key=True)
    agent_id = Column(String, index=True, default="")
    kind = Column(String, default="log")  # log | telemetry | lifecycle | error | update
    level = Column(String, default="info")
    message = Column(Text, default="")
    data_json = Column(Text, default="{}")
    created_at = Column(Float, default=_ts)


class AVDSRequestNonce(Base):
    __tablename__ = "avds_request_nonces"
    __table_args__ = (UniqueConstraint("agent_id", "nonce", name="uq_avds_nonce"),)
    id = Column(Integer, primary_key=True)
    agent_id = Column(String, index=True, default="")
    nonce = Column(String, default="")
    ts = Column(Float, default=0.0)
    created_at = Column(Float, default=_ts)


class AVDSAssetLink(Base):
    """Links an AVDS agent to the CivicShield asset it assists."""
    __tablename__ = "avds_asset_links"
    id = Column(Integer, primary_key=True)
    agent_id = Column(String, unique=True, index=True, default="")
    asset_id = Column(Integer, index=True, default=0)
    linked_by = Column(String, default="")
    linked_at = Column(Float, default=_ts)
