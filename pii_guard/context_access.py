"""Context Access Module: Controlled, audited access to raw data via context manager.

UnmaskedSession implements __enter__ and __exit__ to provide a controlled
environment where raw PII can be temporarily accessed. The ``with`` statement
guarantees that audit logging occurs regardless of exceptions, and that the
unmasked mode is automatically deactivated when the block exits.
"""

from typing import TYPE_CHECKING
from pii_guard.common import AuditMixin, ExpiredDataError, AccessDeniedError

if TYPE_CHECKING:
    from pii_guard.data_container import SecureUserProfile


class UnmaskedSession(AuditMixin):
    """Context manager for controlled access to raw (unmasked) PII data.

    Usage::

        with UnmaskedSession(profile, "auditor", "Annual IT audit") as session:
            raw_name = session.get_raw("name")

    Key OOP features demonstrated:
        - Context manager protocol (__enter__ / __exit__)
        - Multiple inheritance with AuditMixin
        - Encapsulation of accessor identity and reason
    """

    def __init__(self, profile: "SecureUserProfile", accessor: str, reason: str):
        if not (accessor.startswith("Auditor") or accessor.startswith("Admin")):
            raise AccessDeniedError(accessor=accessor)
        self._profile = profile
        self._accessor = accessor
        self._reason = reason
        self._audit_log: list[dict] = []

    def __enter__(self) -> "UnmaskedSession":
        """Enter the unmasked session and log session start."""
        self.log_access("SESSION_START", "*", self._accessor, reason=self._reason)
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> bool:
        """Exit the unmasked session, log session end, and propagate audit log.

        Audit entries accumulated during the session are propagated back to the
        profile's audit trail so that they are visible through
        ``profile.get_audit_trail()``.

        Returns:
            False — exceptions are never suppressed.
        """
        self.log_access("SESSION_END", "*", self._accessor, reason=self._reason)
        # Propagate audit log to the profile
        for entry in self._audit_log:
            self._profile.log_access(
                action=entry["action"],
                field=entry["field"],
                accessor=entry["accessor"],
                reason=entry.get("reason"),
            )
        return False   # Do not suppress exceptions

    def get_raw(self, key: str) -> str:
        """Retrieve the raw (unmasked) value of a field.

        Args:
            key: The field name to look up.

        Returns:
            The raw, unmasked string value.

        Raises:
            KeyError: If the field does not exist.
            ExpiredDataError: If the data retention period has elapsed.
        """
        if key not in self._profile:
            raise KeyError(f"Field '{key}' not found")
        if self._profile._lifecycle.is_expired():
            raise ExpiredDataError(expiry_date=self._profile._lifecycle.expiry_date)
        raw_value = self._profile._fields[key].value
        self.log_access("RAW_ACCESS", key, self._accessor, reason=self._reason)
        return raw_value
