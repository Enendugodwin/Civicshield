"""AiDR models: security events, YARA rules, AI reviews, response actions, firewall snapshots."""
from __future__ import annotations

import time

from sqlalchemy import Column, Float, Integer, String, Text

from app.database import Base


def _ts() -> float:
    return time.time()


class SecurityEvent(Base):
    __tablename__ = "aidr_events"
    id = Column(Integer, primary_key=True)
    ts = Column(Float, default=_ts, index=True)
    received_at = Column(Float, default=_ts)
    agent_id = Column(String, default="", index=True)
    asset_id = Column(String, default="", index=True)
    hostname = Column(String, default="")
    source = Column(String, default="agent", index=True)
    category = Column(String, default="general", index=True)
    severity = Column(String, default="info", index=True)
    action = Column(String, default="")
    outcome = Column(String, default="")
    src_ip = Column(String, default="", index=True)
    dst_ip = Column(String, default="")
    dst_port = Column(String, default="")
    username = Column(String, default="")
    process = Column(String, default="")
    file_path = Column(String, default="")
    file_hash = Column(String, default="")
    rule_id = Column(String, default="")
    rule_name = Column(String, default="")
    message = Column(Text, default="")
    raw_json = Column(Text, default="{}")
    fingerprint = Column(String, default="", index=True)
    incident_id = Column(Integer, default=0, index=True)


class YaraRule(Base):
    __tablename__ = "aidr_yara_rules"
    id = Column(Integer, primary_key=True)
    name = Column(String, unique=True, nullable=False)
    description = Column(Text, default="")
    source = Column(Text, default="")
    severity = Column(String, default="medium")
    tags_json = Column(Text, default="[]")
    enabled = Column(Integer, default=1)
    builtin = Column(Integer, default=0)
    author = Column(String, default="")
    created_at = Column(Float, default=_ts)
    updated_at = Column(Float, default=_ts)
    last_matched_at = Column(Float, default=0.0)
    match_count = Column(Integer, default=0)


class AiDRReview(Base):
    __tablename__ = "aidr_reviews"
    id = Column(Integer, primary_key=True)
    incident_id = Column(Integer, default=0, index=True)
    model = Column(String, default="fallback")
    summary = Column(Text, default="")
    severity = Column(String, default="medium")
    confidence = Column(Float, default=0.0)
    mitre_json = Column(Text, default="[]")
    actions_json = Column(Text, default="[]")
    next_steps_json = Column(Text, default="[]")
    false_positive_json = Column(String, default="")
    raw_json = Column(Text, default="{}")
    trigger = Column(String, default="manual")
    created_at = Column(Float, default=_ts)


class ResponseAction(Base):
    __tablename__ = "aidr_response_actions"
    id = Column(Integer, primary_key=True)
    incident_id = Column(Integer, default=0, index=True)
    event_id = Column(Integer, default=0)
    agent_id = Column(String, default="", index=True)
    asset_id = Column(String, default="", index=True)
    action_type = Column(String, default="")
    target = Column(String, default="")
    params_json = Column(Text, default="{}")
    reason = Column(Text, default="")
    status = Column(String, default="pending_approval", index=True)
    mode = Column(String, default="manual")  # manual | ai | auto
    requested_by = Column(String, default="")
    approved_by = Column(String, default="")
    rejected_by = Column(String, default="")
    job_id = Column(String, default="")
    result_json = Column(Text, default="{}")
    error = Column(Text, default="")
    reversible = Column(Integer, default=0)
    revert_of = Column(Integer, default=0)
    created_at = Column(Float, default=_ts)
    approved_at = Column(Float, default=0.0)
    completed_at = Column(Float, default=0.0)
    reverted_at = Column(Float, default=0.0)


class AiDRFirewallSnapshot(Base):
    __tablename__ = "aidr_firewall_snapshots"
    id = Column(Integer, primary_key=True)
    agent_id = Column(String, unique=True, nullable=False, index=True)
    asset_id = Column(String, default="")
    supported = Column(Integer, default=0)
    engine = Column(String, default="")
    policy_json = Column(Text, default="{}")
    rules_json = Column(Text, default="[]")
    error = Column(Text, default="")
    rule_count = Column(Integer, default=0)
    collected_at = Column(Float, default=0.0)
