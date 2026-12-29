import copy
import unittest

from avds.errors import SignatureError, ValidationError
from avds.signing import (
    HmacSigner,
    build_envelope,
    keyring_from_mapping,
    verify_envelope,
)

KEY = b"unit-test-signing-key-material-0001"
OTHER_KEY = b"unit-test-signing-key-material-0002"


class SigningTests(unittest.TestCase):
    def setUp(self):
        self.signer = HmacSigner(KEY, "lab-key-1")
        self.payload = {"policy_id": "demo-policy", "value": 1}
        self.envelope = build_envelope(self.payload, self.signer)

    def test_round_trip(self):
        self.assertEqual(verify_envelope(self.envelope, {"lab-key-1": KEY}), self.payload)

    def test_envelope_shape(self):
        self.assertEqual(
            set(self.envelope),
            {"schema_version", "alg", "key_id", "payload", "signature"},
        )
        self.assertEqual(self.envelope["alg"], "hmac-sha256")
        self.assertEqual(len(self.envelope["signature"]), 64)

    def test_tampered_payload_is_rejected(self):
        tampered = copy.deepcopy(self.envelope)
        tampered["payload"]["value"] = 2
        with self.assertRaises(SignatureError):
            verify_envelope(tampered, {"lab-key-1": KEY})

    def test_tampered_signature_is_rejected(self):
        tampered = copy.deepcopy(self.envelope)
        tampered["signature"] = "0" * 64
        with self.assertRaises(SignatureError):
            verify_envelope(tampered, {"lab-key-1": KEY})

    def test_relabelled_key_id_is_rejected(self):
        """key_id is inside the signed material, so it cannot be swapped."""
        tampered = copy.deepcopy(self.envelope)
        tampered["key_id"] = "lab-key-2"
        with self.assertRaises(SignatureError):
            verify_envelope(tampered, {"lab-key-2": KEY})

    def test_relabelled_algorithm_is_rejected(self):
        tampered = copy.deepcopy(self.envelope)
        tampered["alg"] = "hmac-sha256 "
        with self.assertRaises(SignatureError):
            verify_envelope(tampered, {"lab-key-1": KEY})

    def test_unknown_key_is_rejected(self):
        with self.assertRaises(SignatureError):
            verify_envelope(self.envelope, {"someone-else": OTHER_KEY})

    def test_missing_signature_is_rejected(self):
        broken = copy.deepcopy(self.envelope)
        del broken["signature"]
        with self.assertRaises(SignatureError):
            verify_envelope(broken, {"lab-key-1": KEY})

    def test_non_object_envelope_is_rejected(self):
        with self.assertRaises(SignatureError):
            verify_envelope("not-an-envelope", {"lab-key-1": KEY})

    def test_invalid_envelope_fields(self):
        for field, values in {
            "signature": ["g" * 64, "ab", None, 42],
            "key_id": ["unknown", None, []],
            "alg": ["unknown", "ed25519", None],
            "payload": [None, [], "text"],
        }.items():
            for value in values:
                with self.subTest(field=field, value=value):
                    broken = {**self.envelope, field: value}
                    with self.assertRaises(SignatureError):
                        verify_envelope(broken, {"lab-key-1": KEY})

    def test_required_envelope_fields(self):
        for field in self.envelope:
            with self.subTest(field=field):
                broken = self.envelope.copy()
                del broken[field]
                with self.assertRaises(SignatureError):
                    verify_envelope(broken, {"lab-key-1": KEY})

    def test_modified_nested_payload(self):
        payload = {"controls": [{"name": "alpha"}]}
        envelope = build_envelope(payload, self.signer)
        envelope["payload"]["controls"][0]["name"] = "alphb"
        with self.assertRaises(SignatureError):
            verify_envelope(envelope, {"lab-key-1": KEY})

    def test_short_key_is_refused(self):
        with self.assertRaises(ValidationError):
            HmacSigner(b"short", "k")

    def test_keyring_from_mapping(self):
        keyring = keyring_from_mapping({"k1": "x" * 16, "k2": "y" * 32})
        self.assertEqual(set(keyring), {"k1", "k2"})
        self.assertIsInstance(keyring["k1"], bytes)

    def test_keyring_rejects_short_secret(self):
        with self.assertRaises(ValidationError):
            keyring_from_mapping({"k1": "tooshort"})

    def test_wrong_key_with_right_id_fails(self):
        envelope = build_envelope(self.payload, HmacSigner(OTHER_KEY, "lab-key-1"))
        with self.assertRaises(SignatureError):
            verify_envelope(envelope, {"lab-key-1": KEY})


if __name__ == "__main__":
    unittest.main()
