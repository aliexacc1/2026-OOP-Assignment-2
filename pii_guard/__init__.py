"""PII Lifecycle & Masking System Package.

A secure-by-default Object-Oriented framework for managing and masking Personally Identifiable Information (PII).
"""

from .common import PIIType, SensitivityLevel, PIIError, InvalidPIITypeError, ExpiredDataError
from .masking import MaskingRule, NameMasking, PhoneMasking, EmailMasking, SSNMasking, NoMasking
from .lifecycle import DataLifecycle
from .data_container import PIIField, SecureUserProfile
from .context_access import UnmaskedSession

__all__ = [
    "PIIType",
    "SensitivityLevel",
    "PIIError",
    "InvalidPIITypeError",
    "ExpiredDataError",
    "MaskingRule",
    "NameMasking",
    "PhoneMasking",
    "EmailMasking",
    "SSNMasking",
    "NoMasking",
    "DataLifecycle",
    "PIIField",
    "SecureUserProfile",
    "UnmaskedSession",
]
