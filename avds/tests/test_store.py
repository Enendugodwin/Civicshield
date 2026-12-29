import unittest
from datetime import timedelta

from avds.controller.store import PolicyStore
from avds.errors import NotFoundError, SignatureError, UnavailableError
from avds.models import Policy
from avds.signing import HmacSigner, build_envelope
from avds.timeutil import to_iso, utcnow
from tests.fixtures import active_network_only, example_policy

KEY = b"unit-test-store-key-material-0001"
KEYRING = {"store-key": KEY}
SIGNER = HmacSigner(KEY, "store-key")


class PolicyStoreTests(unittest.TestCase):
    def setUp(self):
        self.store = PolicyStore(KEYRING)

    def add(self, document):
        return self.store.add(build_envelope(document, SIGNER))

    def test_ingest_requires_configured_keys(self):
        with self.assertRaises(UnavailableError):
            PolicyStore().add(build_envelope(example_policy(), SIGNER))

    def test_add_and_version(self):
        result = self.add(example_policy())
        self.assertEqual(result["policy_id"], "cve-2025-59287-wsus-exposure")
        self.assertEqual(result["version"], 1)
        self.assertEqual(result["state"], "pending_approval")
        self.assertTrue(result["requires_approval"])
        self.assertEqual(self.add(example_policy())["version"], 2)
        self.assertEqual(self.store.version("cve-2025-59287-wsus-exposure"), 2)
        self.assertEqual(len(self.store), 1)

    def test_versions_are_retained(self):
        first = example_policy()
        self.add(first)
        second = example_policy()
        second["title"] = "Updated title for the WSUS exposure policy"
        self.add(second)
        self.assertEqual(self.store.get(first["policy_id"], 1).title, first["title"])
        self.assertEqual(self.store.latest(first["policy_id"]).title, second["title"])
        with self.assertRaises(NotFoundError):
            self.store.get(first["policy_id"], 9)

    def test_bad_signature_is_rejected(self):
        envelope = build_envelope(example_policy(), SIGNER)
        envelope["signature"] = "f" * 64
        with self.assertRaises(SignatureError):
            self.store.add(envelope)

    def test_signed_but_invalid_policy_is_rejected(self):
        with self.assertRaises(SignatureError):
            self.add({"schema_version": "1.0", "policy_id": "incomplete"})

    def test_unsigned_document_is_rejected(self):
        with self.assertRaises(SignatureError):
            self.store.add(example_policy())

    def test_summaries_and_state_filter(self):
        self.add(example_policy())
        self.assertEqual(len(self.store.summaries()), 1)
        self.assertEqual(self.store.summaries(state="active"), [])
        self.assertEqual(len(self.store.summaries(state="pending_approval")), 1)
        self.assertEqual(len(self.store.summaries(layer="endpoint")), 1)
        self.assertEqual(self.store.summaries(layer="hybrid"), [])

    def test_only_active_policies_reach_agents(self):
        self.add(example_policy())  # pending approval
        self.assertEqual(self.store.active_for("network"), [])
        self.assertEqual(self.store.active_for("endpoint"), [])

    def test_active_policy_is_distributed_by_layer(self):
        self.add(active_network_only())
        network = self.store.active_for("network")
        self.assertEqual(len(network), 1)
        self.assertEqual(network[0]["version"], 1)
        self.assertEqual(network[0]["policy"]["policy_id"], "cve-2025-59287-wsus-exposure")
        self.assertEqual(self.store.active_for("endpoint"), [])

    def test_hybrid_control_reaches_both_layers(self):
        data = active_network_only()
        data["controls"][0]["layer"] = "hybrid"
        self.add(data)
        self.assertEqual(len(self.store.active_for("network")), 1)
        self.assertEqual(len(self.store.active_for("endpoint")), 1)

    def test_expired_active_policy_is_not_distributed(self):
        expiry = utcnow() + timedelta(days=30)
        data = active_network_only()
        data["lifecycle"]["expires_at"] = to_iso(expiry)
        self.add(data)
        self.assertEqual(len(self.store.active_for("network")), 1)
        later = expiry + timedelta(seconds=1)
        self.assertEqual(self.store.active_for("network", now=later), [])

    def test_unknown_policy_is_not_found(self):
        with self.assertRaises(NotFoundError):
            self.store.latest("no-such-policy")

    def test_stored_policy_round_trips(self):
        self.add(example_policy())
        self.assertEqual(
            self.store.latest("cve-2025-59287-wsus-exposure"), Policy(example_policy())
        )


if __name__ == "__main__":
    unittest.main()
