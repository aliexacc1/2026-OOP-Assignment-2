"""Lifecycle Module: Retention period enforcement and expiry detection.

Encapsulates the data lifecycle logic using @property for computed expiry dates.
The object itself determines whether data should be considered expired,
following the principle that objects should own their own behaviour.
"""

from datetime import datetime, timedelta


class DataLifecycle:
    """Manages the lifecycle (retention period) of personal data.

    Attributes:
        _collected_at: The datetime when the data was originally collected.
        _retention_days: Number of days the data should be retained.
    """

    def __init__(self, collected_at: datetime, retention_days: int):
        self._collected_at = collected_at
        self._retention_days = retention_days

    @property
    def expiry_date(self) -> datetime:
        """Compute the expiry date based on collection date and retention period."""
        return self._collected_at + timedelta(days=self._retention_days)

    def is_expired(self) -> bool:
        """Check whether the data retention period has elapsed."""
        return datetime.now() > self.expiry_date

    def __repr__(self) -> str:
        return (
            f"DataLifecycle(collected={self._collected_at:%Y-%m-%d}, "
            f"expires={self.expiry_date:%Y-%m-%d})"
        )
