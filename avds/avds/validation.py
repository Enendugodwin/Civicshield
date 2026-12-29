"""A small, dependency-free JSON Schema (subset) validator.

Why not just depend on ``jsonschema``? Two reasons:

1. AVDS must run in restricted, offline environments (a lab controller or a
   hardened agent host) where adding PyPI dependencies is a change-control
   item.
2. Policy documents are security artefacts. A schema typo must fail loudly
   instead of silently skipping a check, so this module implements a narrow,
   explicit keyword set and :func:`assert_supported_keywords` lets the test
   suite lint the schemas we ship.

Supported keywords are listed in :data:`SUPPORTED_KEYWORDS`. Anything else is
ignored at validation time (per JSON Schema, unknown keywords are
annotations) but flagged by the lint helper.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List

from .errors import SchemaError, ValidationError
from .jsonutil import canonical_bytes, deep_equal
from .timeutil import parse_iso

SUPPORTED_KEYWORDS = frozenset(
    {
        "type",
        "enum",
        "const",
        "required",
        "properties",
        "additionalProperties",
        "items",
        "minItems",
        "maxItems",
        "uniqueItems",
        "minLength",
        "maxLength",
        "pattern",
        "format",
        "minimum",
        "maximum",
        "exclusiveMinimum",
        "exclusiveMaximum",
        "anyOf",
        "oneOf",
        "allOf",
        "not",
        # annotations: legal, never enforced
        "$schema",
        "$id",
        "$comment",
        "title",
        "description",
        "examples",
        "default",
        "deprecated",
    }
)

ANNOTATION_KEYWORDS = frozenset(
    {
        "$schema",
        "$id",
        "$comment",
        "title",
        "description",
        "examples",
        "default",
        "deprecated",
    }
)

_FORMATS_HANDLED = frozenset({"date-time", "uri", "uri-reference"})
_URI_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.\-]*:[^\s]*$")
_PATTERN_CACHE: Dict[str, "re.Pattern[str]"] = {}


def _type_ok(value: Any, name: str) -> bool:
    if name == "object":
        return isinstance(value, dict)
    if name == "array":
        return isinstance(value, list)
    if name == "string":
        return isinstance(value, str)
    if name == "boolean":
        return isinstance(value, bool)
    if name == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if name == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if name == "null":
        return value is None
    raise SchemaError("unknown schema type {!r}".format(name))


def type_name(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    return type(value).__name__


def _compile(pattern: str) -> "re.Pattern[str]":
    compiled = _PATTERN_CACHE.get(pattern)
    if compiled is None:
        try:
            compiled = re.compile(pattern)
        except re.error as exc:
            raise SchemaError("invalid 'pattern' {!r}: {}".format(pattern, exc)) from exc
        _PATTERN_CACHE[pattern] = compiled
    return compiled


def _format_ok(value: str, fmt: str) -> bool:
    if fmt == "date-time":
        try:
            parse_iso(value)
        except ValueError:
            return False
        return True
    if fmt in ("uri", "uri-reference"):
        return bool(_URI_RE.match(value))
    return True  # unknown formats are annotations only


def _errors_for(instance: Any, schema: Any, path: str) -> List[str]:
    errors: List[str] = []
    _walk(instance, schema, path, errors)
    return errors


def _walk(instance: Any, schema: Any, path: str, errors: List[str]) -> None:
    if schema is True:
        return
    if schema is False:
        errors.append("{}: no value is allowed here".format(path))
        return
    if not isinstance(schema, dict):
        raise SchemaError("schema node at {} must be an object or boolean".format(path))

    if "const" in schema and not deep_equal(instance, schema["const"]):
        errors.append("{}: must equal {}".format(path, _preview(schema["const"])))

    if "enum" in schema:
        options = schema["enum"]
        if not isinstance(options, list):
            raise SchemaError("'enum' at {} must be an array".format(path))
        if not any(deep_equal(instance, option) for option in options):
            errors.append("{}: must be one of {}".format(path, _preview(options)))

    expected = schema.get("type")
    if expected is not None:
        names = expected if isinstance(expected, list) else [expected]
        if not isinstance(names, list):
            raise SchemaError("'type' at {} must be a string or array".format(path))
        if not any(_type_ok(instance, name) for name in names):
            errors.append(
                "{}: expected {}, got {}".format(
                    path,
                    " or ".join(str(n) for n in names),
                    type_name(instance),
                )
            )
            return  # type-specific keywords would only add noise

    if "allOf" in schema:
        for index, sub in enumerate(_as_list(schema["allOf"], "allOf", path)):
            _walk(instance, sub, path, errors)

    if "anyOf" in schema:
        branches = _as_list(schema["anyOf"], "anyOf", path)
        if not any(not _errors_for(instance, sub, path) for sub in branches):
            errors.append(
                "{}: does not match any accepted shape ({} options)".format(path, len(branches))
            )

    if "oneOf" in schema:
        branches = _as_list(schema["oneOf"], "oneOf", path)
        matches = sum(1 for sub in branches if not _errors_for(instance, sub, path))
        if matches != 1:
            errors.append(
                "{}: must match exactly one shape (matched {})".format(path, matches)
            )

    if "not" in schema and not _errors_for(instance, schema["not"], path):
        errors.append("{}: matches a forbidden shape".format(path))

    if isinstance(instance, dict):
        _walk_object(instance, schema, path, errors)
    elif isinstance(instance, list):
        _walk_array(instance, schema, path, errors)
    elif isinstance(instance, str):
        _walk_string(instance, schema, path, errors)
    elif isinstance(instance, (int, float)) and not isinstance(instance, bool):
        _walk_number(instance, schema, path, errors)


def _walk_object(instance: dict, schema: dict, path: str, errors: List[str]) -> None:
    required = schema.get("required")
    if required is not None:
        if not isinstance(required, list):
            raise SchemaError("'required' at {} must be an array".format(path))
        for key in required:
            if key not in instance:
                errors.append("{0}.{1}: missing required property '{1}'".format(path, key))

    properties = schema.get("properties") or {}
    if not isinstance(properties, dict):
        raise SchemaError("'properties' at {} must be an object".format(path))

    for key, sub in properties.items():
        if key in instance:
            _walk(instance[key], sub, "{}.{}".format(path, key), errors)

    additional = schema.get("additionalProperties", True)
    if additional is False:
        for key in instance:
            if key not in properties:
                errors.append("{0}.{1}: unexpected property '{1}'".format(path, key))
    elif isinstance(additional, dict):
        for key in instance:
            if key not in properties:
                _walk(instance[key], additional, "{}.{}".format(path, key), errors)


def _walk_array(instance: list, schema: dict, path: str, errors: List[str]) -> None:
    min_items = schema.get("minItems")
    if min_items is not None and len(instance) < min_items:
        errors.append("{}: needs at least {} item(s), has {}".format(path, min_items, len(instance)))
    max_items = schema.get("maxItems")
    if max_items is not None and len(instance) > max_items:
        errors.append("{}: allows at most {} item(s), has {}".format(path, max_items, len(instance)))

    items = schema.get("items")
    if items is not None:
        for index, value in enumerate(instance):
            _walk(value, items, "{}[{}]".format(path, index), errors)

    if schema.get("uniqueItems"):
        seen: Dict[bytes, int] = {}
        for index, value in enumerate(instance):
            marker = canonical_bytes(value)
            if marker in seen:
                errors.append(
                    "{}: duplicate item (index {} repeats index {})".format(
                        path, index, seen[marker]
                    )
                )
            else:
                seen[marker] = index


def _walk_string(instance: str, schema: dict, path: str, errors: List[str]) -> None:
    min_length = schema.get("minLength")
    if min_length is not None and len(instance) < min_length:
        errors.append("{}: must be at least {} character(s)".format(path, min_length))
    max_length = schema.get("maxLength")
    if max_length is not None and len(instance) > max_length:
        errors.append("{}: must be at most {} character(s)".format(path, max_length))

    pattern = schema.get("pattern")
    if pattern is not None and not _compile(pattern).search(instance):
        errors.append("{}: does not match required pattern {!r}".format(path, pattern))

    fmt = schema.get("format")
    if fmt is not None and not _format_ok(instance, fmt):
        errors.append("{}: is not a valid {} value".format(path, fmt))


def _walk_number(instance: float, schema: dict, path: str, errors: List[str]) -> None:
    minimum = schema.get("minimum")
    if minimum is not None and instance < minimum:
        errors.append("{}: must be >= {}".format(path, minimum))
    maximum = schema.get("maximum")
    if maximum is not None and instance > maximum:
        errors.append("{}: must be <= {}".format(path, maximum))
    exclusive_min = schema.get("exclusiveMinimum")
    if exclusive_min is not None and instance <= exclusive_min:
        errors.append("{}: must be > {}".format(path, exclusive_min))
    exclusive_max = schema.get("exclusiveMaximum")
    if exclusive_max is not None and instance >= exclusive_max:
        errors.append("{}: must be < {}".format(path, exclusive_max))


def _as_list(value: Any, keyword: str, path: str) -> list:
    if not isinstance(value, list):
        raise SchemaError("'{}' at {} must be an array".format(keyword, path))
    return value


def _preview(value: Any) -> str:
    text = canonical_bytes(value).decode("utf-8")
    if len(text) > 160:
        text = text[:157] + "..."
    return text


def validate(instance: Any, schema: Any, path: str = "$") -> List[str]:
    """Return a list of human-readable problems; empty means valid."""
    return _errors_for(instance, schema, path)


def check(instance: Any, schema: Any, where: str = "payload") -> None:
    """Raise :class:`ValidationError` if ``instance`` violates ``schema``."""
    errors = validate(instance, schema)
    if errors:
        raise ValidationError(errors, where=where)


def assert_supported_keywords(schema: Any, path: str = "$") -> List[str]:
    """Lint a schema for typos or unsupported keywords.

    Used by the test suite so a typo such as ``"min_lenght"`` cannot silently
    disable a constraint on a security-relevant document.
    """
    problems: List[str] = []
    _lint(schema, path, problems)
    return problems


def _lint(schema: Any, path: str, problems: List[str]) -> None:
    if isinstance(schema, bool):
        return
    if not isinstance(schema, dict):
        problems.append("{}: schema node must be an object or boolean".format(path))
        return
    for key, value in schema.items():
        if key not in SUPPORTED_KEYWORDS:
            problems.append("{}: unsupported keyword '{}'".format(path, key))
        if key in ANNOTATION_KEYWORDS:
            continue
        if key == "properties" and isinstance(value, dict):
            for name, sub in value.items():
                _lint(sub, "{}.properties.{}".format(path, name), problems)
        elif key == "additionalProperties" and isinstance(value, dict):
            _lint(value, "{}.additionalProperties".format(path), problems)
        elif key == "items":
            _lint(value, "{}.items".format(path), problems)
        elif key in ("allOf", "anyOf", "oneOf") and isinstance(value, list):
            for index, sub in enumerate(value):
                _lint(sub, "{}.{}[{}]".format(path, key, index), problems)
        elif key == "not":
            _lint(value, "{}.not".format(path), problems)
