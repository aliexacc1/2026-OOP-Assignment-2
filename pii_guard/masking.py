"""Masking Policy Module: Strategy + Callable Pattern.

Defines pluggable masking strategies via the Strategy design pattern.
Each concrete rule inherits from MaskingRule (ABC) and implements __call__,
making the rule object itself callable: ``masked = rule(raw_value)``.
"""

from abc import ABC, abstractmethod


class MaskingRule(ABC):
    """Abstract base class for all masking strategies.

    Subclasses must implement ``__call__`` to define their masking logic.
    The Callable protocol allows uniform invocation regardless of the
    concrete masking algorithm.
    """

    @abstractmethod
    def __call__(self, value: str) -> str:
        """Apply masking to the given value. Callable protocol."""
        raise NotImplementedError("Subclasses must implement __call__")

    def __repr__(self) -> str:
        return f"{self.__class__.__name__}()"


class NameMasking(MaskingRule):
    """Masks personal names, keeping only the first character(s).

    Example:
        >>> NameMasking()(\"김태수\")
        '김**'
    """

    def __init__(self, keep_first: int = 1):
        self._keep_first = keep_first

    def __call__(self, value: str) -> str:
        if len(value) <= self._keep_first:
            return value
        return value[:self._keep_first] + "*" * (len(value) - self._keep_first)


class PhoneMasking(MaskingRule):
    """Masks phone numbers, keeping only the last N digits.

    Example:
        >>> PhoneMasking()(\"010-1234-5678\")
        '***-****-5678'
    """

    def __init__(self, keep_last: int = 4):
        self._keep_last = keep_last

    def __call__(self, value: str) -> str:
        digits = value.replace("-", "")
        masked = "*" * (len(digits) - self._keep_last) + digits[-self._keep_last:]
        if "-" in value:
            parts = value.split("-")
            result, idx = [], 0
            for part in parts:
                seg = masked[idx:idx + len(part)]
                result.append(seg)
                idx += len(part)
            return "-".join(result)
        return masked


class EmailMasking(MaskingRule):
    """Masks email addresses, keeping the first 2 chars of local part.

    Example:
        >>> EmailMasking()(\"user@example.com\")
        'us**@example.com'
    """

    def __call__(self, value: str) -> str:
        local, domain = value.split("@")
        masked_local = local[:2] + "*" * max(len(local) - 2, 1)
        return f"{masked_local}@{domain}"


class SSNMasking(MaskingRule):
    """Masks Korean SSN (주민등록번호), keeping only the birth date portion.

    Example:
        >>> SSNMasking()(\"990101-1234567\")
        '990101-*******'
    """

    def __call__(self, value: str) -> str:
        if "-" in value:
            front, _ = value.split("-")
            return f"{front}-*******"
        return value[:6] + "*" * (len(value) - 6)


class NoMasking(MaskingRule):
    """A rule that performs no masking (returns the raw value).

    Example:
        >>> NoMasking()("25")
        '25'
    """

    def __call__(self, value: str) -> str:
        return value
