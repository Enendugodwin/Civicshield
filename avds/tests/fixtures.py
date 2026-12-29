"""Shared test fixtures.

Not named ``test_*`` so ``unittest discover`` does not treat it as a test module.
"""

import json
from pathlib import Path

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "policy.wsus.example.json"


def example_policy() -> dict:
    """The illustrative WSUS policy, freshly parsed each time."""
    return json.loads(EXAMPLE.read_text(encoding="utf-8"))


def active_network_only() -> dict:
    """A policy that is eligible for distribution to a network agent."""
    data = example_policy()
    data["controls"] = [c for c in data["controls"] if c["layer"] == "network"]
    data["validation"]["status"] = "passed"
    data["lifecycle"]["state"] = "active"
    data["lifecycle"]["approved_by"] = "alice"
    return data
