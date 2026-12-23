"""DeepSeek provider configuration and OpenAI-compatible request shape."""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "app"))

from ai.config import load_ai_config  # noqa: E402
from ai.muse_spark_adapter import generate_plan  # noqa: E402
from ai.schemas2 import FindingContext, RemediationPlanPayload  # noqa: E402

CTX = FindingContext(finding_id="F-1", rule_id="R-1", title="Open RDP", severity="high",
                     asset_hostname="app01", evidence=["port open"], service_impact="billing")


def test_deepseek_config_and_request_headers():
    cfg = load_ai_config({
        "CIVICSHIELD_AI_PROVIDER": "deepseek",
        "DEEPSEEK_API_KEY": "test-key",
        "DEEPSEEK_API_BASE_URL": "https://opencode.ai/inference/go/v1",
        "DEEPSEEK_MODEL_ID": "deepseek-v4.1-flash",
    })
    assert cfg.provider == "deepseek" and cfg.model_enabled
    assert cfg.base_url.endswith("/go/v1") and cfg.model_id == "deepseek-v4.1-flash"
    body = RemediationPlanPayload(
        finding_id="F-1", plain_language="p", technical_explanation="t", evidence=["e"],
        consequences="c", corrective_action="a", prerequisites=[], required_approvals=[],
        rollback="r", verification_steps=["v"]).model_dump_json().encode()
    seen = {}

    def fake_post(url, headers, payload, timeout):
        seen["url"] = url
        seen["headers"] = headers
        seen["body"] = json.loads(payload)
        return 200, json.dumps({"choices": [{"message": {"content": body.decode()}}]}).encode()

    res = generate_plan(CTX, cfg, http_post=fake_post)
    assert res.ok and res.model_used == "deepseek-v4.1-flash"
    assert seen["url"] == "https://opencode.ai/inference/go/v1/chat/completions"
    assert seen["headers"]["Authorization"] == "Bearer test-key"
    assert seen["headers"]["User-Agent"] == "CivicShield/1.0"
    assert seen["headers"]["x-opencode-session"] == "civicshield"
    assert seen["body"]["model"] == "deepseek-v4.1-flash" and seen["body"]["temperature"] == 0


def test_deepseek_direct_api_defaults_and_disabled_without_key():
    cfg = load_ai_config({"CIVICSHIELD_AI_PROVIDER": "deepseek"})
    assert cfg.base_url == "https://api.deepseek.com/v1"
    assert cfg.model_id == "deepseek-chat" and not cfg.model_enabled
