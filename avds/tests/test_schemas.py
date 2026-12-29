import json
import unittest
from pathlib import Path

from avds import models
from avds.models import load_schema, policy_errors, schema_names
from avds.validation import validate

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"


class SchemaTests(unittest.TestCase):
    def test_expected_schemas_are_shipped(self):
        self.assertEqual(
            schema_names(), ("agent_info", "envelope", "heartbeat", "policy")
        )

    def test_every_schema_declares_identity_and_type(self):
        for name in schema_names():
            with self.subTest(schema=name):
                schema = load_schema(name)
                self.assertIn("$id", schema)
                self.assertEqual(schema["type"], "object")

    def test_python_constants_match_schema_enums(self):
        policy = load_schema("policy")
        controls = policy["properties"]["controls"]["items"]
        self.assertEqual(
            list(models.POLICY_STATES),
            policy["properties"]["lifecycle"]["properties"]["state"]["enum"],
        )
        self.assertEqual(list(models.CONTROL_LAYERS), controls["properties"]["layer"]["enum"])
        self.assertEqual(list(models.CONTROL_KINDS), controls["properties"]["kind"]["enum"])
        self.assertEqual(
            list(models.AGENT_TYPES),
            load_schema("agent_info")["properties"]["agent_type"]["enum"],
        )
        self.assertEqual(
            list(models.HEALTH_STATUSES),
            load_schema("heartbeat")["properties"]["health"]["properties"]["status"]["enum"],
        )

    def test_high_risk_controls_are_a_subset_of_known_kinds(self):
        self.assertTrue(models.HIGH_RISK_KINDS.issubset(set(models.CONTROL_KINDS)))

    def test_example_policy_is_valid(self):
        document = json.loads((EXAMPLES / "policy.wsus.example.json").read_text(encoding="utf-8"))
        self.assertEqual(policy_errors(document), [])

    def test_example_heartbeat_is_valid(self):
        document = json.loads((EXAMPLES / "heartbeat.example.json").read_text(encoding="utf-8"))
        self.assertEqual(validate(document, load_schema("heartbeat")), [])

    def test_example_config_is_json_object(self):
        document = json.loads((ROOT / "config" / "avds.example.json").read_text(encoding="utf-8"))
        self.assertIn("controller", document)
        self.assertIn("agent", document)


if __name__ == "__main__":
    unittest.main()
