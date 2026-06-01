"""Common Module: Shared enumerations, custom exceptions, and cross-cutting audit logging.

This module defines the foundational types used across the PII Lifecycle & Masking System:
- PIIType / SensitivityLevel: Enum-based type-safe constants
- PIIError hierarchy: Domain-specific exception classes
- AuditMixin: Mixin class for audit logging via multiple inheritance
"""

from enum import Enum
from datetime import datetime


# ──────────────────────────────────────────────────────────
#  Enumerations
# ──────────────────────────────────────────────────────────

class PIIType(Enum):
    """Enumeration of PII (Personally Identifiable Information) categories."""
    NAME = "name"
    PHONE = "phone"
    EMAIL = "email"
    SSN = "ssn"
    AGE = "age"
    PUBLIC = "public"


class SensitivityLevel(Enum):
    """Risk-based data classification levels."""
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


# ──────────────────────────────────────────────────────────
#  Custom Exception Hierarchy
# ──────────────────────────────────────────────────────────

class PIIError(Exception):
    """Base exception for the PII Lifecycle & Masking System."""
    def __init__(self, message: str):
        super().__init__(message)


class ExpiredDataError(PIIError):
    """Raised when attempting to access data beyond its retention period."""
    def __init__(self, expiry_date: datetime | None = None):
        if expiry_date:
            message = f"Data expired on {expiry_date}. Access denied per retention policy."
        else:
            message = "Cannot access expired data."
        super().__init__(message)


class AccessDeniedError(PIIError):
    """Raised when an unauthorized access attempt is detected."""
    def __init__(self, accessor: str | None = None):
        if accessor:
            message = f"Accessor '{accessor}' lacks clearance to create an UnmaskedSession."
        else:
            message = "Access denied: Insufficient privileges."
        super().__init__(message)


class InvalidPIITypeError(PIIError):
    """Raised when an invalid PII type or sensitivity level is provided."""
    def __init__(self, expected: str | None = None, got: str | None = None):
        if expected and got:
            message = f"Expected {expected}, got {got}"
        else:
            message = "Invalid PII type or sensitivity level."
        super().__init__(message)


# ──────────────────────────────────────────────────────────
#  Mixin for Audit Logging (Multiple Inheritance)
# ──────────────────────────────────────────────────────────

class AuditMixin:
    """Mixin class providing audit logging capabilities.

    Designed for multiple inheritance with SecureUserProfile and UnmaskedSession.
    Subclasses must initialise ``_audit_log`` in their own ``__init__``.
    """
    _audit_log: list[dict]

    def log_access(self, action: str, field: str, accessor: str,
                   reason: str | None = None) -> None:
        """Record an audit entry with timestamp, action, field, accessor, and optional reason."""
        entry = {
            "timestamp": datetime.now().isoformat(timespec='minutes'),
            "action": action,
            "field": field,
            "accessor": accessor,
        }
        if reason is not None:
            entry["reason"] = reason
        self._audit_log.append(entry)

    def get_audit_trail(self) -> list[dict]:
        """Return a copy of the full audit trail."""
        return list(self._audit_log)
