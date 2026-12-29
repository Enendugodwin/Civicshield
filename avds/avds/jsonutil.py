"""Canonical JSON helpers.

Policy signatures must not depend on key order or whitespace, so every hash
and signature in AVDS is computed over :func:`canonical_bytes`.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any, Optional

from .errors import ValidationError


def canonical_bytes(obj: Any) -> bytes:
    """Serialize ``obj`` deterministically (sorted keys, no whitespace)."""
    try:
        text = json.dumps(
            obj,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except TypeError as exc:  # pragma: no cover - defensive
        raise ValidationError(["value is not JSON-serializable: {}".format(exc)])
    return text.encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def deep_equal(left: Any, right: Any) -> bool:
    """JSON equality that keeps ``true`` distinct from ``1``.

    Python's ``==`` treats ``True == 1`` and ``1 == 1.0`` alike. JSON Schema
    does not: ``{"const": 1}`` must not match ``true``.
    """
    left_bool, right_bool = isinstance(left, bool), isinstance(right, bool)
    if left_bool or right_bool:
        return left_bool and right_bool and left is right
    if isinstance(left, dict) or isinstance(right, dict):
        if not (isinstance(left, dict) and isinstance(right, dict)):
            return False
        if set(left) != set(right):
            return False
        return all(deep_equal(left[key], right[key]) for key in left)
    if isinstance(left, list) or isinstance(right, list):
        if not (isinstance(left, list) and isinstance(right, list)):
            return False
        if len(left) != len(right):
            return False
        return all(deep_equal(a, b) for a, b in zip(left, right))
    if isinstance(left, (int, float)) and isinstance(right, (int, float)):
        return left == right
    return type(left) is type(right) and left == right


def load_json(path: os.PathLike) -> Any:
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def dump_json(obj: Any, path: Optional[os.PathLike] = None, indent: int = 2) -> str:
    text = json.dumps(obj, indent=indent, ensure_ascii=False, sort_keys=False) + "\n"
    if path is not None:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        with open(target, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
    return text
