import json
import unittest
from pathlib import Path

from avds.errors import SchemaError, ValidationError
from avds.validation import assert_supported_keywords, check, validate

ROOT = Path(__file__).resolve().parents[1]


class ValidatorTests(unittest.TestCase):
    def test_type_mismatch_is_reported_with_path(self):
        errors = validate({"a": 1}, {"type": "object", "properties": {"a": {"type": "string"}}})
        self.assertEqual(len(errors), 1)
        self.assertIn("$.a", errors[0])
        self.assertIn("expected string", errors[0])

    def test_integer_does_not_accept_boolean(self):
        self.assertTrue(validate(True, {"type": "integer"}))
        self.assertFalse(validate(5, {"type": "integer"}))

    def test_required_property(self):
        errors = validate({"a": 1}, {"type": "object", "required": ["a", "b"]})
        self.assertEqual(len(errors), 1)
        self.assertIn("missing required property 'b'", errors[0])

    def test_additional_properties_false_catches_typos(self):
        schema = {"type": "object", "properties": {"a": {}}, "additionalProperties": False}
        errors = validate({"a": 1, "typo": 2}, schema)
        self.assertEqual(len(errors), 1)
        self.assertIn("unexpected property 'typo'", errors[0])

    def test_additional_properties_schema_validates_values(self):
        schema = {"type": "object", "additionalProperties": {"type": "integer"}}
        self.assertEqual(validate({"x": 1}, schema), [])
        self.assertTrue(validate({"x": "no"}, schema))

    def test_enum(self):
        self.assertEqual(validate("b", {"enum": ["a", "b"]}), [])
        self.assertTrue(validate("c", {"enum": ["a", "b"]}))

    def test_const_keeps_true_distinct_from_one(self):
        self.assertEqual(validate(True, {"const": True}), [])
        self.assertTrue(validate(1, {"const": True}))

    def test_pattern_uses_search_semantics(self):
        self.assertEqual(validate("abc-123", {"type": "string", "pattern": "[0-9]{3}"}), [])
        self.assertTrue(validate("abc", {"type": "string", "pattern": "[0-9]{3}"}))

    def test_length_bounds(self):
        schema = {"type": "string", "minLength": 2, "maxLength": 4}
        self.assertEqual(validate("abc", schema), [])
        self.assertTrue(validate("a", schema))
        self.assertTrue(validate("abcde", schema))

    def test_numeric_bounds(self):
        schema = {"type": "number", "minimum": 0, "maximum": 1}
        self.assertEqual(validate(0.5, schema), [])
        self.assertTrue(validate(-0.1, schema))
        self.assertTrue(validate(1.1, schema))

    def test_array_items_bounds_and_uniqueness(self):
        schema = {
            "type": "array",
            "minItems": 1,
            "maxItems": 3,
            "uniqueItems": True,
            "items": {"type": "string"},
        }
        self.assertEqual(validate(["a", "b"], schema), [])
        self.assertTrue(validate([], schema))
        self.assertTrue(validate(["a", "a"], schema))
        self.assertTrue(validate(["a", "b", "c", "d"], schema))
        self.assertTrue(validate(["a", 2], schema))

    def test_unique_items_works_for_objects(self):
        schema = {"type": "array", "uniqueItems": True}
        self.assertTrue(validate([{"a": 1}, {"a": 1}], schema))
        self.assertEqual(validate([{"a": 1}, {"a": 2}], schema), [])

    def test_nested_error_paths(self):
        schema = {
            "type": "object",
            "properties": {
                "controls": {
                    "type": "array",
                    "items": {"type": "object", "required": ["kind"]},
                }
            },
        }
        errors = validate({"controls": [{"kind": "x"}, {}]}, schema)
        self.assertEqual(len(errors), 1)
        self.assertTrue(errors[0].startswith("$.controls[1].kind:"), errors[0])

    def test_unexpected_nested_property_path(self):
        schema = {
            "type": "object",
            "properties": {
                "controls": {
                    "type": "array",
                    "items": {"type": "object", "additionalProperties": False},
                },
            }
        }
        with self.assertRaises(ValidationError) as caught:
            check({"controls": [{}, {"typo": 1}]}, schema)
        self.assertEqual(caught.exception.code, "validation_error")
        self.assertEqual(len(caught.exception.details), 1)
        self.assertTrue(caught.exception.details[0].startswith("$.controls[1].typo:"))

    def test_any_of(self):
        schema = {"anyOf": [{"type": "string"}, {"type": "null"}]}
        self.assertEqual(validate("x", schema), [])
        self.assertEqual(validate(None, schema), [])
        self.assertTrue(validate(5, schema))

    def test_one_of_requires_exactly_one_match(self):
        schema = {"oneOf": [{"type": "integer"}, {"type": "number"}]}
        self.assertEqual(validate(5.5, schema), [])
        self.assertTrue(validate(5, schema))  # matches both

    def test_not(self):
        schema = {"not": {"enum": ["forbidden"]}}
        self.assertEqual(validate("fine", schema), [])
        self.assertTrue(validate("forbidden", schema))

    def test_union_type(self):
        schema = {"type": ["string", "null"]}
        self.assertEqual(validate("x", schema), [])
        self.assertEqual(validate(None, schema), [])
        self.assertTrue(validate(1, schema))

    def test_date_time_format(self):
        schema = {"type": "string", "format": "date-time"}
        self.assertEqual(validate("2026-12-13T00:00:00Z", schema), [])
        self.assertTrue(validate("yesterday", schema))

    def test_unknown_format_is_ignored(self):
        self.assertEqual(validate("anything", {"type": "string", "format": "colour"}), [])

    def test_check_raises_with_all_details(self):
        with self.assertRaises(ValidationError) as caught:
            check({"a": 1}, {"type": "object", "required": ["a", "b", "c"]}, where="thing")
        self.assertIn("thing rejected", caught.exception.message)
        self.assertEqual(len(caught.exception.details), 2)

    def test_invalid_regex_is_a_schema_bug(self):
        with self.assertRaises(SchemaError):
            validate("x", {"type": "string", "pattern": "("})

    def test_lint_flags_unsupported_keyword(self):
        problems = assert_supported_keywords({"type": "string", "min_lenght": 3})
        self.assertEqual(len(problems), 1)
        self.assertIn("min_lenght", problems[0])

    def test_shipped_schemas_have_no_unsupported_keywords(self):
        for path in sorted((ROOT / "avds" / "schemas").glob("*.json")):
            with self.subTest(schema=path.name):
                schema = json.loads(path.read_text(encoding="utf-8"))
                self.assertEqual(assert_supported_keywords(schema), [])


if __name__ == "__main__":
    unittest.main()
