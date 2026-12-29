import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from avds.cli import main

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "policy.wsus.example.json"


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class JsonOutputTests(unittest.TestCase):
    def test_version_and_schema_list(self):
        from avds import SCHEMA_VERSION, __version__

        code, out, err = run_cli(["--json", "version"])
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(json.loads(out), {"version": __version__, "schema_version": SCHEMA_VERSION})
        code, out, err = run_cli(["--json", "schema", "list"])
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(json.loads(out)["schemas"], run_cli(["schema", "list"])[1].splitlines())

    def test_validation_results(self):
        code, out, err = run_cli(["--json", "validate", str(EXAMPLE)])
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(json.loads(out), {"path": str(EXAMPLE), "valid": True, "kind": "policy", "errors": []})
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "invalid.json"
            for text in ("{", "{}"):
                path.write_text(text, encoding="utf-8")
                code, out, err = run_cli(["--json", "validate", str(path)])
                self.assertEqual((code, err), (1, ""))
                self.assertFalse(json.loads(out)["valid"])
                self.assertTrue(json.loads(out)["errors"])
        self.assertEqual(run_cli(["--json", "validate", str(path)])[0], 2)


class ValidateCommandTests(unittest.TestCase):
    def test_valid_policy(self):
        code, out, _ = run_cli(["validate", str(EXAMPLE)])
        self.assertEqual(code, 0)
        self.assertIn("OK", out)
        self.assertIn("policy", out)

    def test_valid_heartbeat_example(self):
        code, out, _ = run_cli(["validate", str(ROOT / "examples" / "heartbeat.example.json")])
        self.assertEqual(code, 0)
        self.assertIn("heartbeat", out)

    def test_invalid_policy(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.json"
            document = json.loads(EXAMPLE.read_text(encoding="utf-8"))
            del document["controls"]
            path.write_text(json.dumps(document), encoding="utf-8")
            code, _, err = run_cli(["validate", str(path)])
            self.assertEqual(code, 1)
            self.assertIn("INVALID", err)
            self.assertIn("controls", err)

    def test_malformed_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "broken.json"
            path.write_text("{nope", encoding="utf-8")
            code, _, err = run_cli(["validate", str(path)])
            self.assertEqual(code, 1)
            self.assertIn("not valid JSON", err)

    def test_missing_file(self):
        code, _, err = run_cli(["validate", str(ROOT / "does-not-exist.json")])
        self.assertEqual(code, 2)
        self.assertIn("file not found", err)


class SchemaCommandTests(unittest.TestCase):
    def test_list(self):
        code, out, _ = run_cli(["schema", "list"])
        self.assertEqual(code, 0)
        self.assertEqual(out.split(), ["agent_info", "envelope", "heartbeat", "policy"])

    def test_print_policy(self):
        code, out, _ = run_cli(["schema", "policy"])
        self.assertEqual(code, 0)
        schema = json.loads(out)
        self.assertEqual(schema["properties"]["schema_version"]["const"], "1.0")

    def test_unknown_schema(self):
        code, _, err = run_cli(["schema", "gossip"])
        self.assertEqual(code, 2)
        self.assertIn("unknown schema", err)


class SignVerifyTests(unittest.TestCase):
    def test_round_trip(self):
        secret = "cli-test-signing-key-material-0001"
        with tempfile.TemporaryDirectory() as tmp:
            envelope_path = Path(tmp) / "envelope.json"
            with mock.patch.dict(os.environ, {"AVDS_TEST_KEY": secret}):
                code, out, _ = run_cli(
                    [
                        "sign",
                        str(EXAMPLE),
                        "--key-id",
                        "cli-key",
                        "--key-env",
                        "AVDS_TEST_KEY",
                        "-o",
                        str(envelope_path),
                    ]
                )
                self.assertEqual(code, 0, out)
                self.assertTrue(envelope_path.exists())

                code, out, _ = run_cli(
                    [
                        "verify",
                        str(envelope_path),
                        "--key-env",
                        "AVDS_TEST_KEY",
                        "--key-id",
                        "cli-key",
                    ]
                )
                self.assertEqual(code, 0, out)
                self.assertIn("SIGNATURE OK", out)
                self.assertIn("cve-2025-59287-wsus-exposure", out)

    def test_sign_without_key_env_is_a_usage_error(self):
        code, _, err = run_cli(
            ["sign", str(EXAMPLE), "--key-id", "cli-key", "--key-env", "AVDS_MISSING_KEY"]
        )
        self.assertEqual(code, 2)
        self.assertIn("AVDS_MISSING_KEY", err)

    def test_verify_without_any_key_is_a_usage_error(self):
        code, _, err = run_cli(["verify", str(EXAMPLE)])
        self.assertEqual(code, 2)
        self.assertIn("provide --keys-env", err)

    def test_verify_detects_tampering(self):
        secret = "cli-test-signing-key-material-0002"
        with tempfile.TemporaryDirectory() as tmp:
            envelope_path = Path(tmp) / "envelope.json"
            with mock.patch.dict(os.environ, {"AVDS_TEST_KEY": secret}):
                run_cli(
                    [
                        "sign",
                        str(EXAMPLE),
                        "--key-id",
                        "cli-key",
                        "--key-env",
                        "AVDS_TEST_KEY",
                        "-o",
                        str(envelope_path),
                    ]
                )
                envelope = json.loads(envelope_path.read_text(encoding="utf-8"))
                envelope["payload"]["title"] = "Tampered title for the test case"
                envelope_path.write_text(json.dumps(envelope), encoding="utf-8")
                code, _, err = run_cli(
                    [
                        "verify",
                        str(envelope_path),
                        "--key-env",
                        "AVDS_TEST_KEY",
                        "--key-id",
                        "cli-key",
                    ]
                )
                self.assertEqual(code, 2)
                self.assertIn("signature", err.lower())


class MiscCommandTests(unittest.TestCase):
    def test_version(self):
        code, out, _ = run_cli(["version"])
        self.assertEqual(code, 0)
        self.assertIn("0.1.0", out)

    def test_missing_config_file(self):
        code, _, err = run_cli(["--config", "no-such-config.json", "version"])
        self.assertEqual(code, 2)
        self.assertIn("config file not found", err)


if __name__ == "__main__":
    unittest.main()
