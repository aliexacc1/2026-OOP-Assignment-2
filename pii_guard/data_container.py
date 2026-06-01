"""Data Container Module: Structured PII storage with secure-by-default access control.

- PIIField: @dataclass with @property/@setter for encapsulation and @staticmethod
  for format validation.
- SecureUserProfile: Implements collections.abc.Mapping to behave like a native
  Python dictionary while enforcing masking and lifecycle checks on every access.
  Uses multiple inheritance with AuditMixin for audit logging.
"""

import re
from dataclasses import dataclass, field
from collections.abc import Mapping
from typing import Iterator

from pii_guard.common import PIIType, SensitivityLevel, InvalidPIITypeError, ExpiredDataError, AuditMixin
from pii_guard.masking import MaskingRule
from pii_guard.lifecycle import DataLifecycle


# ──────────────────────────────────────────────────────────
#  PIIField — @dataclass with @property and @staticmethod
# ──────────────────────────────────────────────────────────

@dataclass
class PIIField:
    """Represents a single PII data field with type and sensitivity metadata.

    Demonstrates:
        - @dataclass for concise declaration
        - @property / @setter for sensitivity validation (encapsulation)
        - @staticmethod for format validation
    """
    name: str
    pii_type: PIIType
    value: str
    _sensitivity: SensitivityLevel = field(default=SensitivityLevel.MEDIUM)

    @property
    def sensitivity(self) -> SensitivityLevel:
        """Get the sensitivity level of this field."""
        return self._sensitivity

    @sensitivity.setter
    def sensitivity(self, level: SensitivityLevel) -> None:
        """Set sensitivity level with type validation."""
        if not isinstance(level, SensitivityLevel):
            raise InvalidPIITypeError(expected="SensitivityLevel", got=type(level).__name__)
        self._sensitivity = level

    @staticmethod
    def validate_format(pii_type: PIIType, value: str) -> bool:
        """Validate that the value matches the expected format for its type.

        Args:
            pii_type: The PII category to validate against.
            value: The raw string value to check.

        Returns:
            True if the value matches the expected format, False otherwise.
        """
        patterns = {
            PIIType.PHONE: r"^\d{2,3}-\d{3,4}-\d{4}$",
            PIIType.EMAIL: r"^[^@]+@[^@]+\.[^@]+$",
            PIIType.SSN: r"^\d{6}-\d{7}$",
        }
        pattern = patterns.get(pii_type)
        if pattern is None:
            return True
        return bool(re.match(pattern, value))


# ──────────────────────────────────────────────────────────
#  SecureUserProfile — Mapping + AuditMixin (Multiple Inheritance)
# ──────────────────────────────────────────────────────────

class SecureUserProfile(Mapping, AuditMixin):
    """A secure, dictionary-like container for user PII.

    Implements collections.abc.Mapping to integrate with Python's
    built-in ecosystem while enforcing masking on every access.

    Key OOP features demonstrated:
        - collections.abc.Mapping protocol (__getitem__, __len__, __iter__)
        - Multiple inheritance with AuditMixin
        - Magic methods: __contains__, __repr__, __str__, __add__
        - @classmethod factory method: from_dict()
        - Composition with DataLifecycle and MaskingRule objects
    """

    def __init__(
        self,
        fields: list[PIIField],
        lifecycle: DataLifecycle,
        masking_rules: dict[PIIType, MaskingRule],
    ):
        self._fields: dict[str, PIIField] = {f.name: f for f in fields}
        self._lifecycle = lifecycle
        self._masking_rules = masking_rules
        self._audit_log: list[dict] = []

    # --- Mapping abstract methods (required) ---

    def __getitem__(self, key: str) -> str:
        """Return the *masked* value for the given field key.

        Performs lifecycle validation before returning any value.
        If the data is expired, raises ExpiredDataError.
        If a masking rule exists for the field's PII type, applies it.
        """
        if key not in self._fields:
            raise KeyError(f"Field '{key}' not found")
        if self._lifecycle.is_expired():
            raise ExpiredDataError(expiry_date=self._lifecycle.expiry_date)
        pii_field = self._fields[key]
        rule = self._masking_rules.get(pii_field.pii_type)
        if rule:
            return rule(pii_field.value)   # Callable: rule.__call__(value)
        # Secure by Default: apply default masking for unregistered types
        return "*" * len(pii_field.value)

    def __len__(self) -> int:
        """Return the number of PII fields in this profile."""
        return len(self._fields)

    def __iter__(self) -> Iterator[str]:
        """Iterate over field names."""
        return iter(self._fields)

    # --- Additional magic methods ---

    def __contains__(self, key: object) -> bool:
        """Check if a field name exists in this profile."""
        return key in self._fields

    def __repr__(self) -> str:
        status = "EXPIRED" if self._lifecycle.is_expired() else "ACTIVE"
        return (
            f"SecureUserProfile(fields={len(self)}, status={status}, "
            f"lifecycle={self._lifecycle!r})"
        )

    def __str__(self) -> str:
        lines = [f"SecureUserProfile ({len(self)} fields):"]
        for key in self:
            try:
                lines.append(f"  {key}: {self[key]}")
            except ExpiredDataError:
                lines.append(f"  {key}: [EXPIRED]")
        return "\n".join(lines)

    def __add__(self, other: "SecureUserProfile") -> "SecureUserProfile":
        """Merge two profiles. Fields from 'other' override duplicates."""
        merged_fields = list(self._fields.values()) + [
            f for f in other._fields.values() if f.name not in self._fields
        ]
        merged_rules = {**self._masking_rules, **other._masking_rules}
        return SecureUserProfile(merged_fields, self._lifecycle, merged_rules)

    def set_masking_rule(self, pii_type: PIIType, rule: MaskingRule) -> None:
        """Set or update a masking rule for a specific PII type."""
        self._masking_rules[pii_type] = rule

    # --- Factory method ---

    @classmethod
    def from_dict(
        cls,
        data: dict[str, str],
        type_map: dict[str, PIIType],
        lifecycle: DataLifecycle,
        masking_rules: dict[PIIType, MaskingRule],
    ) -> "SecureUserProfile":
        """Create a SecureUserProfile from a plain dictionary.

        Args:
            data: Mapping of field names to raw string values.
            type_map: Mapping of field names to their PIIType.
            lifecycle: DataLifecycle instance for retention enforcement.
            masking_rules: Mapping of PIIType to MaskingRule strategies.

        Returns:
            A new SecureUserProfile instance.
        """
        fields = [
            PIIField(name=k, pii_type=type_map.get(k, PIIType.NAME), value=v)
            for k, v in data.items()
        ]
        return cls(fields, lifecycle, masking_rules)
