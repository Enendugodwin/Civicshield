"""Error hierarchy shared by every AVDS component.

Each error carries a stable machine-readable ``code`` and an HTTP ``status``
so the controller can map internal failures onto API responses without a
translation table that can drift out of sync.
"""

from __future__ import annotations

from typing import Iterable, List, Optional


class AvdsError(Exception):
    """Base class for expected, non-programmer AVDS failures."""

    code = "avds_error"
    status = 400

    def __init__(self, message: str, details: Optional[Iterable[str]] = None) -> None:
        super().__init__(message)
        self.message = message
        self.details: List[str] = list(details or [])

    def to_dict(self) -> dict:
        payload = {"code": self.code, "message": self.message}
        if self.details:
            payload["details"] = self.details
        return payload


class ValidationError(AvdsError):
    """Input does not satisfy the documented schema or a cross-field rule."""

    code = "validation_error"
    status = 400

    def __init__(self, details: Iterable[str], where: str = "payload") -> None:
        items = list(details)
        summary = items[0] if items else "invalid input"
        if len(items) > 1:
            summary = "{} (and {} more problem(s))".format(summary, len(items) - 1)
        self.where = where
        super().__init__("{} rejected: {}".format(where, summary), items)


class SchemaError(AvdsError):
    """A schema we ship is malformed or uses an unsupported keyword."""

    code = "schema_error"
    status = 500


class SignatureError(AvdsError):
    """A signed envelope failed verification or is not trustworthy."""

    code = "signature_error"
    status = 400


class NotFoundError(AvdsError):
    code = "not_found"
    status = 404


class ConflictError(AvdsError):
    code = "conflict"
    status = 409


class UnauthorizedError(AvdsError):
    code = "unauthorized"
    status = 401


class PayloadTooLargeError(AvdsError):
    code = "payload_too_large"
    status = 413


class UnavailableError(AvdsError):
    """A capability is deliberately disabled because it is not configured."""

    code = "unavailable"
    status = 503


class ControllerError(AvdsError):
    """Client-side failure while talking to the controller."""

    code = "controller_error"
    status = 0

    def __init__(self, code: str, message: str, status: int = 0) -> None:
        super().__init__(message)
        self.code = code
        self.status = status
