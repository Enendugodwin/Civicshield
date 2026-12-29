import copy
import json
import unittest
from pathlib import Path

from avds.errors import ValidationError
from avds.models import (
    AgentInfo,
    Control,
    Heartbeat,
    Policy,
    make_policy_id,
    policy_errors,
)
from avds.timeutil import parse_iso

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "policy.wsus.example.json"


def example_policy() -> dict:
    return json.loads(EXAMPLE.read_text(encoding="utf-8"))


def active_policy() -> dict:
    data = example_policy()
    data["validation"]["status"] = "passed"
    data["lifecycle"]["state"] = "active"
    data["lifecycle"]["approved_by"] = "alice"
    return data


class PolicyTests(unittest.TestCase):
    def test_example_round_trips(self):
        policy = Policy(example_policy())
        self.assertEqual(policy.policy_id, "cve-2025-59287-wsus-exposure")
        self.assertEqual(policy.cve_ids, ("CVE-2025-59287",))
        self.assertEqual(policy.state, "pending_approval")
        self.assertEqual(policy.to_dict(), example_policy())
        self.assertEqual(Policy(json.loads(policy.to_json())), policy)

    def test_missing_field_is_rejected(self):
        data = example_policy()
        del data["controls"]
        errors = policy_errors(data)
        self.assertTrue(any("controls" in e for e in errors), errors)

    def test_misspelled_field_is_rejected(self):
        data = example_policy()
        data["confidance"] = {"score": 1, "basis": "typo"}
        errors = policy_errors(data)
        self.assertTrue(any("unexpected property 'confidance'" in e for e in errors), errors)

    def test_bad_cve_format(self):
        data = example_policy()
        data["cve_ids"] = ["2025-59287"]
        self.assertTrue(any("cve_ids[0]" in e for e in policy_errors(data)))

    def test_bad_attack_technique_id(self):
        data = example_policy()
        data["attack_path"]["technique_ids"] = ["TA0001"]
        self.assertTrue(any("technique_ids" in e for e in policy_errors(data)))

    def test_confidence_out_of_range(self):
        data = example_policy()
        data["confidence"]["score"] = 1.5
        self.assertTrue(any("confidence.score" in e for e in policy_errors(data)))

    def test_patch_required_is_fixed_true(self):
        data = example_policy()
        data["remediation"]["patch_required"] = False
        errors = policy_errors(data)
        self.assertTrue(any("patch_required" in e for e in errors), errors)

    def test_root_cause_note_must_be_substantive(self):
        data = example_policy()
        data["remediation"]["root_cause_note"] = "patch it"
        self.assertTrue(any("root_cause_note" in e for e in policy_errors(data)))

    def test_invalid_policy_combinations(self):
        cases = [
            ("validation", {"status": "not_tested"}, "validation.status: must be 'passed'"),
            ("lifecycle", {"state": "approved", "approved_by": None}, "lifecycle.approved_by: required"),
            ("lifecycle", {"approved_by": None}, "lifecycle.approved_by: required"),
            ("lifecycle", {"expires_at": "2026-01-01T00:00:00Z"}, "lifecycle.expires_at: must be after"),
            ("controls", {"fail_mode": "monitor", "rationale": None}, "monitor-mode controls need a rationale"),
            ("controls", {"requires_approval": False}, "'service_disable' is high risk"),
        ]
        for section, changes, message in cases:
            with self.subTest(section=section, changes=changes):
                data = active_policy()
                target = data[section]
                if section == "controls":
                    target = next(c for c in target if c["kind"] == "service_disable")
                for key, value in changes.items():
                    if value is None:
                        del target[key]
                    else:
                        target[key] = value
                errors = policy_errors(data)
                self.assertEqual(len(errors), 1, errors)
                self.assertIn(message, errors[0])

    def test_expired_detection(self):
        data = active_policy()
        data["lifecycle"]["expires_at"] = "2026-12-20T00:00:00Z"
        policy = Policy(data)
        self.assertFalse(policy.is_expired(parse_iso("2026-12-19T23:59:59Z")))
        self.assertTrue(policy.is_expired(parse_iso("2026-12-20T00:00:00Z")))

    def test_with_state_requires_actor_for_approval(self):
        policy = Policy(example_policy())
        with self.assertRaises(ValidationError):
            policy.with_state("approved")
        approved = policy.with_state("approved", actor="alice")
        self.assertEqual(approved.state, "approved")
        self.assertEqual(approved.to_dict()["lifecycle"]["approved_by"], "alice")
        self.assertEqual(policy.state, "pending_approval")  # original untouched

    def test_high_risk_flag_propagates_to_policy(self):
        policy = Policy(example_policy())
        self.assertTrue(policy.requires_approval)
        self.assertIn("service_disable", set(c.kind for c in policy.controls))

    def test_layers_and_grouping(self):
        policy = Policy(example_policy())
        self.assertEqual(policy.layers, ("network", "endpoint"))
        grouped = policy.controls_for
        self.assertEqual(len(grouped["network"]), 1)
        self.assertTrue(policy.applies_to("network"))
        self.assertTrue(policy.applies_to("endpoint"))
        self.assertIsInstance(grouped["network"][0], Control)

    def test_network_only_policy_does_not_apply_to_endpoint(self):
        data = example_policy()
        data["controls"] = [c for c in data["controls"] if c["layer"] == "network"]
        policy = Policy(data)
        self.assertFalse(policy.applies_to("endpoint"))
        self.assertFalse(policy.requires_approval)

    def test_summary_is_compact_and_stable(self):
        summary = Policy(example_policy()).summary()
        self.assertEqual(
            set(summary),
            {
                "policy_id",
                "title",
                "state",
                "cve_ids",
                "attack_vector",
                "layers",
                "requires_approval",
                "expired",
            },
        )

    def test_rejects_non_object(self):
        with self.assertRaises(ValidationError):
            Policy(["not", "a", "policy"])

    def test_unknown_state_rejected_by_with_state(self):
        with self.assertRaises(ValidationError):
            Policy(example_policy()).with_state("deployed")

    def test_canonical_bytes_ignore_key_order(self):
        data = example_policy()
        shuffled = dict(reversed(list(copy.deepcopy(data).items())))
        self.assertEqual(Policy(data).canonical_bytes(), Policy(shuffled).canonical_bytes())


class PolicyIdTests(unittest.TestCase):
    def test_builds_valid_id(self):
        self.assertEqual(
            make_policy_id(["CVE-2025-59287"], "WSUS exposure"),
            "cve-2025-59287-wsus-exposure",
        )

    def test_rejects_missing_cve(self):
        with self.assertRaises(ValidationError):
            make_policy_id([], "x")

    def test_truncates_long_slugs(self):
        policy_id = make_policy_id(["CVE-2025-1111"], "a" * 200)
        self.assertLessEqual(len(policy_id), 64)
        self.assertTrue(policy_id.startswith("cve-2025-1111-"))


class AgentRecordTests(unittest.TestCase):
    def test_agent_info_build_is_valid(self):
        info = AgentInfo.build(
            agent_id="lab-net-01",
            agent_type="network",
            hostname="host.lab",
            os_name="Linux",
            agent_version="0.1.0",
            capabilities=["firewall_block"],
            labels={"env": "lab"},
        )
        self.assertEqual(info.capabilities, ("firewall_block",))
        self.assertEqual(info.to_dict()["labels"], {"env": "lab"})

    def test_agent_info_rejects_unknown_capability(self):
        with self.assertRaises(ValidationError):
            AgentInfo.build(
                agent_id="lab-net-01",
                agent_type="network",
                hostname="host.lab",
                os_name="Linux",
                agent_version="0.1.0",
                capabilities=["format_disk"],
            )

    def test_heartbeat_build_and_validation(self):
        beat = Heartbeat.build(
            agent_id="lab-ep-01",
            agent_type="endpoint",
            hostname="win.lab",
            os_name="Windows Server 2022",
            agent_version="0.1.0",
            seq=3,
            health_status="degraded",
            uptime_s=12.5,
            notes="policy apply failed",
            event_counts={"heartbeat": 3},
            policy_ids_active=["cve-2025-59287-wsus-exposure"],
        )
        self.assertEqual(beat.seq, 3)
        self.assertEqual(beat.health_status, "degraded")
        self.assertIsNone(beat.policy_version)

    def test_heartbeat_rejects_negative_seq(self):
        with self.assertRaises(ValidationError):
            Heartbeat.build(
                agent_id="lab-ep-01",
                agent_type="endpoint",
                hostname="win.lab",
                os_name="Windows",
                agent_version="0.1.0",
                seq=-1,
            )

    def test_heartbeat_rejects_extra_telemetry_fields(self):
        beat = Heartbeat.build(
            agent_id="lab-ep-01",
            agent_type="endpoint",
            hostname="win.lab",
            os_name="Windows",
            agent_version="0.1.0",
            seq=1,
        ).to_dict()
        beat["telemetry"] = {"captured_payloads": [1, 2, 3]}
        with self.assertRaises(ValidationError):
            Heartbeat(beat)


if __name__ == "__main__":
    unittest.main()
